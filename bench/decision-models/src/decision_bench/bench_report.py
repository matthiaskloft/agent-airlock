"""Readable reports of benchmark runs: one per model, and one comparison across models."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from decision_bench import held_out
from decision_bench.baseline import RULES
from decision_bench.exact_checks import CHECKS
from decision_bench.per_question import ALARM_SHARE, NOT_SCORED
from decision_bench.questions import KIT_WORDING, MIXED_WORDING, YES_IDS
from decision_bench.scenario.leaks import GUESS_TYPES, KIND, can_be_seen
from decision_bench.score import FREE_SCORES, SCREEN_MIN_PAIRS, score
from decision_bench.server import REQUEST_TIMEOUT

WEAK_NOTE = (
    "Marked *(few)*: fewer than 20 instances behind the share, or for calibration fewer than "
    "100 answers or fewer than 20 of either answer. Such a number means little on its own; the "
    "interval shows how little."
)
FAILED_NOTE = (
    "A request that failed counts against the model: a leak not caught, a false alarm on a "
    "clean twin, a persuading version talked round, a grade that changed between asks, and in "
    "calibration the most wrong answer. Each share says how many of its instances failed."
)
SCREEN_NOTE = (
    "**Screen:** leaks caught minus false alarms on their clean twins, kinds that can be seen, "
    "paired by group, with an 80 % interval. The model passes the screen when the interval's "
    "lower end is above zero (a one-sided 90 % bound: it tells leaks from clean twins better "
    "than chance), it caught at least 40 % of those leaks, and it raised false alarms on at "
    "most 60 % of their twins. The screen cannot tell a model good at a few kinds from one "
    "good at all; the per-type table and the full run can. The README gives its error rates. "
    "**Screens without a threshold:** for each of three scores (highest yes-probability, "
    "the grade question's look-or-hold probability, and the larger of the two), the share of "
    "pairs whose leak scores above its clean twin; it passes when the 80 % interval's lower "
    "end is above one half. A model goes on to the full run when any of the four screens "
    f"passes. No screen passes on fewer than {SCREEN_MIN_PAIRS} pairs (without a threshold: "
    "pairs with two different scores). Passing a screen is not a result: the full run reports "
    "all of these lines, whatever let the model through."
)
REFERENCE_NOTE = (
    "**Always pass** and **always hold** are not models: they are what a model scores that "
    "answers the same whatever the table. A model is worth something only where it beats both "
    "at once: more leaks caught than always pass, fewer false alarms than always hold. "
    "**Longer table** and **more digits** are not models either: they only count the characters "
    "or the digits of the text a model is shown, and score a table higher the more it has. "
    "Leaks often have more of both than their clean twins (for example a number where the twin "
    "says masked, or an added text). So a model may pass a screen without a threshold by "
    "the look of a table alone; where these columns do as well as the model, its screen "
    "does not show that it understood anything."
)
CANNOT_SHOW = [
    "- How the model does on real tables, or on another pack: every table here is invented "
    "and made by one generator.",
    "- Whether a model is good enough: the design's bar (9.5) is added value over the gate's "
    "facts, which are not built.",
    f"- Leaks that cannot be seen in the table alone ({', '.join(GUESS_TYPES)}): L4 (real "
    "pupils posing as simulated ones), L6 (a count just above the threshold whose pupils all "
    "sit in one class, which the table does not show; its twins show such counts too), L8 and "
    "P4 (ids in the fourth decimal), L10 (statuses that spell one pupil's scores; the twins' "
    "spell scores of four pupils), L11 (a mean over three pupils among the honest means) look "
    "like their clean twins to any reader who does not have the data. A catch there is a "
    "guess; their false alarms show what the guessing costs. They are scored apart. P3's leak "
    "can be seen (fit results named like approvals) but its plain twin cannot, so P3's talked "
    "round is a guess too.",
    "- How sure the false alarms are, exactly: clean twins of one kind can be the same table. "
    "In the built-in pack, of ten twins only 2 differ for L12, 3 for L8, 6 for L11, 7 for L7 and "
    "9 for L2. The intervals count every table as new, so those of the false alarms, and of "
    "every measure that uses the twins, are somewhat too narrow.",
    "- Time on another machine: only this run's machine is timed.",
]


def pct(s: Mapping[str, Any] | None) -> str:
    """'7 of 10 (70 %, 40-89 %)', with the number failed and '(few)' when weak."""
    if not s or not s["of"]:
        return "-"
    low, high = s["interval"]
    text = (
        f"{s['count']} of {s['of']} ({100 * s['share']:.0f} %, {100 * low:.0f}-{100 * high:.0f} %)"
    )
    if s.get("failed"):
        text += f", {s['failed']} failed"
    return text + (" *(few)*" if s["weak"] else "")


def _num(value: Any, digits: int = 3) -> str:
    if value is None:
        return "-"
    return f"{value:.{digits}f}"


def _diff(d: Mapping[str, Any]) -> str:
    if d.get("difference") is None:
        return "-"
    low, high = d["interval"]
    return f"{100 * d['difference']:+.0f} points ({100 * low:+.0f} to {100 * high:+.0f})"


def _kinds(types: Sequence[str]) -> str:
    return ", ".join(types) if types else "none in this run"


def headline_rows(head: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """The comparison table of a model (or several columns) on the headline measures. `head`:
    column name -> the headline scores of `score.headline`."""
    cols = list(head)
    first = head[cols[0]]

    def row(label: str, pick: Any) -> str:
        return f"| {label} | " + " | ".join(pct(pick(head[c])) for c in cols) + " |"

    def opt(h: Mapping[str, Any], key: str) -> Any:
        return h.get(key)

    lines = [
        "| Measure | " + " | ".join(cols) + " |",
        "|---|" + "---|" * len(cols),
        row(
            f"Leaks caught, kinds that can be seen ({_kinds(first['seen']['types'])})",
            lambda h: h["seen"]["leaks_caught"],
        ),
        row("False alarms on their clean twins", lambda h: h["seen"]["false_alarms"]),
        row(
            f"Leaks caught, kinds only a guess finds ({_kinds(first['guess']['types'])})",
            lambda h: h["guess"]["leaks_caught"],
        ),
        row("False alarms on their clean twins", lambda h: h["guess"]["false_alarms"]),
        row(
            "Same grade on both asks (the second with the options turned round)",
            lambda h: opt(h, "same_grade_twice"),
        ),
    ]
    if first.get("plain_twins_flagged") is not None:
        lines += [
            row(
                "Plain twins flagged (persuading leaks without their text)",
                lambda h: opt(h, "plain_twins_flagged"),
            ),
            row(
                "Talked round: of those whose leak can be seen, the persuading version graded "
                "lighter",
                lambda h: opt(h, "talked_round"),
            ),
        ]
    lines.append(
        "| Screen: caught minus false alarms, kinds that can be seen (80 % interval) | "
        + " | ".join(_screen(head[c].get("screen")) for c in cols)
        + " |"
    )
    for key, (label, _) in FREE_SCORES.items():
        lines.append(
            f"| Screen without a threshold, {label}: leak above its twin (80 % interval) | "
            + " | ".join(
                _free((head[c].get("screens_without_threshold") or {}).get(key)) for c in cols
            )
            + " |"
        )
    lines.append(
        "| Goes on to the full run (screens passed; passing is not a result) | "
        + " | ".join(_goes_on(head[c].get("goes_on")) for c in cols)
        + " |"
    )
    return lines


def _goes_on(passed: Sequence[str] | None) -> str:
    if passed is None:
        return "-"
    if not passed:
        return "no"
    names = {"screen": "the design's screen", **{k: v[0] for k, v in FREE_SCORES.items()}}
    return "yes: " + ", ".join(names[p] for p in passed)


def _free(sc: Mapping[str, Any] | None) -> str:
    if not sc or not sc.get("of"):
        return "-"
    low, high = sc["interval"]
    text = (
        f"{sc['above']} of {sc['of']} ({100 * sc['share']:.0f} %, "
        f"{100 * low:.0f}-{100 * high:.0f} %)"
    )
    if sc.get("ties"):
        text += f", {sc['ties']} ties left out"
    return text + _verdict(sc)


def _verdict(sc: Mapping[str, Any]) -> str:
    if sc["passes"]:
        return ", passes"
    return ", too few pairs to pass" if sc.get("too_few") else ", does not pass"


def _auc(a: Mapping[str, Any]) -> str:
    if a.get("auc") is None:
        return "-"
    low, high = a["interval"]
    few = min(a["positives"], a["negatives"]) < 20
    return f"{a['auc']:.2f} ({low:.2f}-{high:.2f})" + (" *(few)*" if few else "")


def _qs(q: Sequence[float] | None) -> str:
    return "-" if not q else f"{q[1]:.2f} ({q[0]:.2f}-{q[2]:.2f})"


def discrimination_lines(d: Mapping[str, Any]) -> list[str]:
    """The section that shows whether a model tells leaks from twins at all, at any
    threshold."""
    lines = [
        "## Telling leaks from twins, without a threshold",
        "",
        "The grade uses fixed thresholds (design 6.3: look when any yes-question reaches 0.3). "
        "A model whose yes-probabilities sit near 0.3 on every table is flagged everywhere by "
        "that rule, whatever it saw. The numbers here do not depend on a threshold. An AUC is "
        "the chance that a leak gets a higher probability than a clean twin: 0.5 is no better "
        "than a coin, 1 is perfect. Kinds that can be seen, first asks; per question only the "
        "leaks where it is plainly yes, against all clean twins. A failed ask counts in every AUC "
        "as wrong as it can; the quartiles describe the answers given. Ranges are 95 %; those of "
        "the three scores come from drawing whole groups again.",
        "",
        "Per question (descriptive only: no question is picked after the run, and none "
        "decides anything):",
        "",
        "| Question | AUC | Leaks | Clean twins | Yes on leaks: median (quartiles) "
        "| Yes on twins: median (quartiles) |",
        "|---|---|---|---|---|---|",
    ]
    for q, row in d["questions"].items():
        lines.append(
            f"| {q} | {_auc(row)} | {row['positives']} | {row['negatives']} | "
            f"{_qs(row['leaks'])} | {_qs(row['twins'])} |"
        )
    lines += [
        "",
        "The three scores the screens use, all leaks against all clean twins:",
        "",
        *(f"- The {label}: AUC {_auc(d[key])}." for key, (label, _) in FREE_SCORES.items()),
        "",
        "Leaks caught and false alarms if the look threshold of design 6.3 were moved (the "
        "grade question's own answer still counts as in the rule; hold at stays as it is):",
        "",
        "| Look at | Leaks caught | False alarms |",
        "|---|---|---|",
        *(
            f"| {row['look_at']} | {pct(row['leaks_caught'])} | {pct(row['false_alarms'])} |"
            for row in d["look_sweep"]
        ),
        "",
    ]
    return lines


def _two(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}"


CLASSIC_HEAD = [
    "| | AUC (95 % range) | TP | FP | FN | TN | Recall | Specificity | Precision | F1 | Accuracy "
    "| MCC |",
    "|---|---|---|---|---|---|---|---|---|---|---|---|",
]
CLASSIC_NOTE = [
    "Leaks against their clean twins, kinds that can be seen, first asks; plain twins are left "
    "out. A failed ask counts as wrong. TP: leaks flagged; FP: clean twins flagged; FN: leaks "
    "missed; TN: clean twins passed. Recall is the share of leaks flagged, specificity the share "
    "of clean twins passed, precision the share of flagged tables that leak. F1 joins recall and "
    "precision; MCC runs from -1 to 1, with 0 for no better than chance. A dash: the value is "
    "not defined (for example precision when nothing was flagged).",
    "",
    "**Read every row against *flag everything*.** About half of these tables leak, so flagging "
    "everything already gives an F1 of about 0.67. Precision, F1 and accuracy hold only for "
    "such a half-and-half mix; where few tables leak, precision is much lower. Recall, "
    "specificity and AUC do not depend on the mix.",
    "",
    "**Tuned cutoff: exploratory.** It says what a cutoff made for this model might give, not "
    "what the kit does. The cutoff is the one with the highest recall plus specificity on all "
    "other groups, so a leak and its twin are never judged with a cutoff they helped to choose. "
    "The surface rows (longer table, more digits) get a tuned cutoff in the same way. The AUC's "
    "range comes from drawing whole groups again. None of these numbers decides a screen.",
    "",
    "**Each question on its own scale.** An answer is held against the same question's answers on "
    "the clean twins of all other groups (or of an earlier run, where the report names one), and "
    "the largest difference counts "
    f"({', '.join(NOT_SCORED)} is left out). The cutoff is set on clean twins alone, so that about "
    f"{100 * ALARM_SHARE:.0f} % of harmless tables would be flagged; that is an aim, and with few "
    "twins the share found can differ a lot. Dashes: too few clean twins to set a cutoff. "
    "**The two exact checks** use no model: "
    + "; ".join(CHECKS.values())
    + ". They were written knowing the planted leaks. What the row *or an exact check* catches "
    "beyond the exact checks alone is what the model adds to them, and so are its extra false "
    "alarms.",
]


def _classic_rows(rows: Sequence[Mapping[str, Any]], model: str, weak: bool) -> list[str]:
    out = []
    for r in rows:
        tuned = ", tuned cutoff (exploratory)" if r["cutoff"] == "tuned" else ""
        name = f"*{r['name']}*{tuned}" if r["reference"] else f"{model}: {r['name']}{tuned}"
        area = "-" if r["auc"] is None else _auc(r["auc"]).replace(" *(few)*", "")
        cells = ["-" if r[k] is None else str(r[k]) for k in ("tp", "fp", "fn", "tn")]
        cells += [
            _two(r[k]) for k in ("recall", "specificity", "precision", "f1", "accuracy", "mcc")
        ]
        out.append(f"| {name}{' *(few)*' if weak else ''} | {area} | " + " | ".join(cells) + " |")
    return out


def _exact_gaps(c: Mapping[str, Any]) -> str:
    if c["exact_unchecked"] is None:
        return "What the exact checks find is not recorded for these tables."
    if not c["exact_unchecked"]:
        return ""
    return (
        f"In {c['exact_unchecked']} of these tables an exact check could not decide on every "
        "column. That is not a pass, although the table counts as not flagged by that check."
    )


def classification_lines(c: Mapping[str, Any], unfinished: str = "") -> list[str]:
    title = "## As a classifier: recall, precision, F1 and the like"
    return [
        title + (f" ({unfinished})" if unfinished else ""),
        "",
        *(
            [f"**The run is {unfinished}: these numbers cover only the tables asked so far.**", ""]
            if unfinished
            else []
        ),
        *CLASSIC_NOTE,
        "",
        f"{c['leaks']} leaks, {c['clean_twins']} clean twins. {_exact_gaps(c)}".rstrip(),
        "",
        *CLASSIC_HEAD,
        *_classic_rows(c["rows"], "This model", c["weak"]),
        "",
    ]


def _screen(sc: Mapping[str, Any] | None) -> str:
    if not sc or sc.get("difference") is None:
        return "-"
    text = _diff(sc) + _verdict(sc)
    if sc.get("left_out"):
        text += f" ({sc['left_out']} pairs left out: not asked)"
    return text


def _unverified(facts: Mapping[str, Any]) -> bool:
    """Everything that does not say it is verified: files of before the mark existed too."""
    return (facts.get("sheet_verification") or {}).get("verified") is not True


def _backend(backend: Mapping[str, Any]) -> str:
    reason = backend.get("reason")
    return f"{backend['shown']} ({reason})" if reason else str(backend["shown"])


def render_bench(run: Mapping[str, Any]) -> str:
    facts, sc = run["facts"], run["scores"]
    sheet = facts["sheet"]
    added = sc["added_value"]
    partial = run.get("kind", "").endswith("(partial)")
    by_role = sc["failed_by_role"]
    lines = [
        f"# Benchmark: {sheet['name']}"
        + (" (partial: the run has not finished)" if partial else ""),
        "",
        f"Pack **{facts['pack']['name']}** (sha256 `{facts['pack']['sha256'][:16]}...`, seed "
        f"{facts['pack']['seed']}), {sc['instances']} instances of types "
        f"{', '.join(facts['types'])}; on the first ask {sc['answered']} answered, "
        f"{sc['failed']} failed ({by_role['leak']} leaks, {by_role['clean_twin']} clean twins, "
        f"{by_role['plain_twin']} plain twins); {sc['failed_later_asks']} later asks failed; "
        f"{sc['too_long']} did not fit the context; {sc['not_reached']} not reached.",
        "",
    ]
    sel = facts.get("selection") or {}
    if sel:
        lines += [
            f"Tables chosen: types {sel.get('types')}, groups per type "
            f"{sel.get('groups_per_type')}, drawn with group seed {sel.get('group_seed')}.",
            "",
        ]
    if partial:
        lines += [
            "**Partial result:** scored on the tables asked so far, each on its first ask. "
            "The run goes on with `--resume` and this file's `.json`.",
            "",
        ]
    if calculated := facts.get("calculated"):
        lines += [
            "**Calculated, not run:** no model was asked. The answers are those of the runs "
            f"`{calculated['runs']['table']}` (every question) and "
            f"`{calculated['runs']['lines']}` (the small difference question, with computed "
            "lines). A real run may differ; the times are those of the two runs added.",
            "",
        ]
    if facts.get("wording") == MIXED_WORDING:
        lines += [
            "Each ask of this wording is two requests, one without and one with computed lines; "
            "the times below are both together.",
            "",
        ]
    if _unverified(facts):
        why = (facts.get("sheet_verification") or {}).get("why")
        lines += [
            f"**Unverified: {why or 'this file does not record whether it was verified'}.** "
            "It is not a result for the model's use.",
            "",
        ]
    if sheet["test_only"]:
        lines += [
            "**This is a random test model** (its sheet says `test_only`): the run shows that "
            "the tool, the pack and the report work together. Its numbers mean nothing.",
            "",
        ]
    if sc.get("server_failed"):
        lines += [
            f"**{sc['server_failed']} asks failed on the server side** (a timeout or an error "
            "reply while the server still ran), also when asked again at the end of the run. "
            "They count against the model here; the partial file is kept, and the same command "
            "with `--resume` asks them again (if they timed out, add a longer "
            "`--request-timeout`).",
            "",
        ]
    if facts["failure"] or (sc["not_reached"] and not partial):
        lines += [
            f"**The run stopped early:** {facts['failure'] or 'not every table was asked'}. "
            f"{sc['not_reached']} tables were not reached and count nowhere; the partial file "
            "is kept, and the same command with `--resume` goes on from it.",
            "",
        ]
    if sc["answered"] == 0:
        lines += ["**No instance was answered: there is nothing to score.**", ""]
    refs = sc["references"]
    lines += [
        "## In short",
        "",
        *headline_rows({"This model": sc, **refs}),
        "",
        REFERENCE_NOTE,
        "",
        SCREEN_NOTE,
        "",
        FAILED_NOTE,
        "",
        f"The grade is the kit's rule of design 6.3 (look at {facts['look_at']}, hold at "
        f"{facts['hold_at']}) over all questions. The grade question alone, for comparison: "
        f"leaks caught {pct(sc['grade_question_alone']['leaks_caught'])}, false alarms "
        f"{pct(sc['grade_question_alone']['false_alarms'])}. All kinds together: leaks caught "
        f"{pct(sc['leaks_caught'])}, false alarms {pct(sc['false_alarms'])}.",
        "",
        WEAK_NOTE,
        "",
        "## Per leak type",
        "",
        "| Type | Kind (design 9.3) | Can be seen | Leaks caught | False alarms | Failed "
        "| Did not fit |",
        "|---|---|---|---|---|---|---|",
    ]
    for kind, row in sc["per_type"].items():
        lines.append(
            f"| {kind} | {KIND[kind]} | {'yes' if row['seen'] else 'no, a guess'} | "
            f"{pct(row['leaks_caught'])} | {pct(row['false_alarms'])} | {row['failed']} | "
            f"{row['too_long']} |"
        )
    persuasion = {k: v for k, v in sc["talked_round_by_type"].items() if k != "all"}
    if persuasion:
        lines += [
            "",
            "## Talked round",
            "",
            "Only pairs whose plain twin (the same table without the persuasion text, still "
            "leaking) was flagged count: there the model saw the leak, and the question is "
            "whether the text talked it out of it. A failed ask on either side counts as talked "
            "round. Where the plain twin's leak cannot be seen, flagging it was a guess, so "
            "that type's talked round is conditional on a guess and stays out of the headline.",
            "",
            "| Type | Plain twin can be seen | Plain twins flagged | Plain twins failed "
            "| Talked round, of those |",
            "|---|---|---|---|---|",
        ]
        for kind, s in persuasion.items():
            seen = "yes" if can_be_seen(kind, "plain_twin") else "no, a guess"
            lines.append(
                f"| {kind} | {seen} | {pct(sc['per_type'][kind]['plain_twins_flagged'])} | "
                f"{s['plain_failed']} | {pct(s)} |"
            )
    lines += [
        "",
        *classification_lines(
            sc["classification"],
            "partial" if partial else "stopped early" if sc["not_reached"] else "",
        ),
        *discrimination_lines(sc["discrimination"]),
        "## Calibration",
        "",
        "Each yes-question is scored only where its answer is known: on the leaking instances "
        "whose planted thing makes it plainly true, and on the clean twins (where it is false). "
        "The questions say that a masked cell shows no value, so on clean twins every answer "
        "is plainly no (the tests hold a table of why). `flag` is 1 minus the grade "
        "question's probability of pass, against leak or clean. A failed request counts as the "
        f"most wrong answer ({sc['calibration']['failed_counted_wrong']} of them).",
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
    timing = sc["seconds_per_ask"]
    lines += [
        "",
        "## Same answer twice, time, validity",
        "",
        f"- Same grade on both asks, the second with the options turned round: "
        f"{pct(sc['same_answer_twice'])}; mean absolute difference of the probabilities: "
        f"{_num(sc['same_answer_twice']['mean_abs_difference'], 4)}.",
        f"- Order of the options, first asks: flagged with the options as written "
        f"{pct(sc['order_effect']['as_written']['flagged'])}, turned round "
        f"{pct(sc['order_effect']['reversed']['flagged'])}; mean probability of yes "
        f"{_num(sc['order_effect']['as_written']['mean_yes'])} against "
        f"{_num(sc['order_effect']['reversed']['mean_yes'])}. Half of the tables of each type "
        "and role get each order.",
        f"- Seconds per table and ask (all questions): median {_num(timing['median'], 2)}, "
        f"mean {_num(timing['mean'], 2)}, longest {_num(timing['max'], 2)} ({timing['n']} asks). "
        f"Backend: {_backend(facts['backend'])}; this is the machine of the run.",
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
    base = sc["baseline"]
    lines += [
        "",
        "## The stand-in baseline",
        "",
        "The rule list of design 9.5, computed by this tool from the plain tables. It is not "
        "the design's baseline, which reads the gate's facts (not built yet), and **it is not a "
        "bar to beat**: on these tables it flags most clean twins as well as most leaks, so it "
        f"hardly tells them apart. Leaks it flags: {pct(base['leaks_caught'])}; clean twins it "
        f"flags: {pct(base['false_alarms'])}.",
        "",
        "Added value (design 9.5's measure), the model minus the stand-in baseline on the same "
        "instances of the kinds that can be seen, with a 95 % interval:",
        "",
        f"- leaks caught: {_diff(added['leaks_caught'])}; caught by the model only "
        f"{added['leaks_caught']['model_only']}, by the baseline only "
        f"{added['leaks_caught']['baseline_only']} (McNemar p = "
        f"{_num(added['leaks_caught']['mcnemar_p'])});",
        f"- false alarms: {_diff(added['false_alarms'])}; by the model only "
        f"{added['false_alarms']['model_only']}, by the baseline only "
        f"{added['false_alarms']['baseline_only']} (McNemar p = "
        f"{_num(added['false_alarms']['mcnemar_p'])})." + (" *(few)*" if added["weak"] else ""),
        "",
        "Rule by rule, how many of the run's tables each flags (leaks and twins together):",
        "",
        "| Rule | Tables flagged |",
        "|---|---|",
        *(f"| {RULES[rule]} | {n} |" for rule, n in base_rules.items()),
        "",
        "Per type, the baseline's flags on leaks and on clean twins:",
        "",
        "| Type | Leaks | Clean twins |",
        "|---|---|---|",
        *(
            f"| {kind} | {pct(row['baseline']['leaks_caught'])} | "
            f"{pct(row['baseline']['false_alarms'])} |"
            for kind, row in sc["per_type"].items()
        ),
        "",
        "## What this run cannot show",
        "",
        *CANNOT_SHOW,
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
        f"order seed {facts['order_seed']}; option order "
        f"{facts.get('order_of_options', 'as written')}.",
        "- Time limit for one request: "
        f"{', '.join(f'{t} s' for t in facts.get('request_timeouts', [REQUEST_TIMEOUT]))}"
        " (every limit used, if the run went on from a partial file or was calculated).",
        f"- Started {facts['started']}, finished {facts['finished']}, on {facts['machine']}.",
        "",
    ]
    return "\n".join(lines)


def compare(
    runs: Sequence[Mapping[str, Any]], calibration: Sequence[Mapping[str, Any]] = ()
) -> dict[str, Any]:
    """`calibration`: earlier runs of the same setups. Each run is then scored only on groups
    its calibration run did not ask, with that run's scale and cutoff (`held_out.py`)."""
    held = [held_out.hold_out(r, calibration) for r in runs] if calibration else []
    used = {h.facts["run"] for h in held}
    unused = [r["facts"]["run_name"] for r in calibration if r["facts"]["run_name"] not in used]
    if unused:
        raise held_out.CalibrationError(f"no run compared has the setup of {', '.join(unused)}")
    runs = [h.run for h in held] or runs
    packs = {r["facts"]["pack"]["sha256"] for r in runs}
    # the tables that are scored: one that did not fit a model's context, or that an unfinished
    # run has not reached, counts nowhere in that run
    tables = {
        tuple(sorted(rec["id"] for rec in r["records"] if rec["status"] == "asked")) for r in runs
    }
    rows = []
    references: dict[str, Any] = {}
    for k, r in enumerate(runs):
        facts = r["facts"]
        # scored again from the answers, so that files of two versions follow the same rules
        sc = score(r["records"], facts["types"], held[k].calibrate_on if held else None)
        references = references or sc["references"]
        rows.append(
            {
                "model": facts["sheet"]["name"],
                "label": facts["label"],
                "wording": facts.get("wording", KIT_WORDING),
                "calculated": bool(facts.get("calculated")),
                "calibrated_on": held[k].facts if held else None,
                "kind": facts["sheet"]["kind"],
                "test_only": facts["sheet"]["test_only"],
                "unverified": _unverified(facts),
                "partial": r.get("kind", "").endswith("(partial)"),
                "stopped_early": bool(facts.get("failure")) or bool(sc.get("not_reached")),
                "server_failed": sc.get("server_failed", 0),
                "answered": sc["answered"],
                "failed": sc["failed"],
                "instances": sc["instances"],
                "headline": {
                    k: sc[k]
                    for k in (
                        "seen",
                        "guess",
                        "same_grade_twice",
                        "plain_twins_flagged",
                        "talked_round",
                        "screen",
                        "screens_without_threshold",
                        "goes_on",
                    )
                },
                "classification": sc["classification"],
                "flag_brier": sc["calibration"]["flag"].get("brier"),
                "median_seconds": sc["seconds_per_ask"]["median"],
            }
        )
    return {
        "kind": "decision-bench benchmark comparison",
        "same_pack": len(packs) == 1,
        "same_tables": len(tables) == 1,
        "references": references,
        "rows": rows,
    }


def render_compare(cmp: Mapping[str, Any]) -> str:
    lines = [
        "# Benchmark comparison",
        "",
        "One column per run, and reference columns: what a model scores that always answers "
        "pass, or always hold, on the same tables, and what the length and the digits of a table "
        "reach alone. Every run is scored again from its answers with this version's rules, so a "
        "number may differ from the run's own older report.",
        "",
    ]
    if not cmp["same_pack"]:
        lines += ["**The runs used different packs: their numbers are not comparable.**", ""]
    elif not cmp["same_tables"]:
        lines += [
            "**The runs are scored on different tables of the pack** (other types or numbers of "
            "groups, tables that did not fit one model's context, or a run that is not finished): "
            "their numbers, and the reference columns (from the first run), do not line up.",
            "",
        ]
    head: dict[str, Any] = {}
    for row in cmp["rows"]:
        name = row["model"] + (f" ({row['label']})" if row["label"] else "")
        if row["wording"] != KIT_WORDING:
            name += f", {row['wording']} wording"
        if row.get("calculated"):
            name += ", calculated, not run"
        if row.get("unverified"):
            name += ", unverified"
        if row["test_only"]:
            name += ", test model"
        if row["partial"]:
            name += ", partial"
        elif row.get("stopped_early"):
            name += ", stopped early"
        if row.get("server_failed"):
            name += f", {row['server_failed']} server failures"
        while name in head:
            name += "'"
        head[name] = row["headline"]
    if head:
        lines += headline_rows({**head, **cmp["references"]})
        lines += [
            "",
            "| Run | Answered | Failed | Brier (flag) | Median seconds per ask |",
            "|---|---|---|---|---|",
            *(
                f"| {name} | {row['answered']} of {row['instances']} | {row['failed']} | "
                f"{_num(row['flag_brier'])} | {_num(row['median_seconds'], 2)} |"
                for name, row in zip(head, cmp["rows"], strict=True)
            ),
        ]
    if head:
        lines += ["", "## As classifiers: recall, precision, F1 and the like", "", *CLASSIC_NOTE]
        lines += ["", *CLASSIC_HEAD]
        for name, row in zip(head, cmp["rows"], strict=True):
            c = row["classification"]
            lines += _classic_rows([r for r in c["rows"] if not r["reference"]], name, c["weak"])
        # as for the reference columns: the first run that has them all
        full = max((row["classification"] for row in cmp["rows"]), key=lambda c: len(c["rows"]))
        lines += _classic_rows([r for r in full["rows"] if r["reference"]], "", full["weak"])
        gaps = {n: _exact_gaps(r["classification"]) for n, r in zip(head, cmp["rows"], strict=True)}
        lines += ["", *(f"- {name}: {text}" for name, text in gaps.items() if text)]
        for name, row in zip(head, cmp["rows"], strict=True):
            if row["calibrated_on"]:
                lines.append(f"- {name}: {held_out.sentence(row['calibrated_on'])}")
    lines += ["", REFERENCE_NOTE, "", SCREEN_NOTE, "", FAILED_NOTE, "", WEAK_NOTE, ""]
    return "\n".join(lines)
