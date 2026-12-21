"""Adapter b under several wordings of the request: how much probability lands on the answer
letters (validity), what the model writes without a grammar, and the known answers.

An investigation tool, not a check: it changes nothing in the checks and grades nothing. Read
the validity first. It measures whether the model answers in the asked form at all, which a
wording can fix; the known answers measure the model, and ten easy cases are too few to choose
a wording by.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict
from typing import Any

from decision_bench.adapter_ordinary import (
    CODES,
    EARLIER_INSTRUCTION,
    INSTRUCTION,
    OrdinaryAdapter,
    PromptStyle,
    Scoring,
    option_lines,
)
from decision_bench.cases import CASES, KnownCase
from decision_bench.server import RunningServer

STYLES: tuple[PromptStyle, ...] = (
    PromptStyle("default"),  # the letter-only instruction, also as a system message
    PromptStyle("earlier", instruction=EARLIER_INSTRUCTION, system=None),
    PromptStyle("letter-only, no system message", system=None),
    PromptStyle("earlier+prefill", instruction=EARLIER_INSTRUCTION, system=None, prefill="Answer:"),
    PromptStyle("default+prefill", prefill="Answer:"),
)


def _is_code(text: str) -> bool:
    letter = text.strip()
    return len(letter) == 1 and letter in CODES


def try_style(
    server: RunningServer, style: PromptStyle, cases: tuple[KnownCase, ...], seed: int = 42
) -> dict[str, Any]:
    adapter = OrdinaryAdapter(server.client, server.n_vocab, seed, min_validity=0.0, style=style)
    rows: dict[str, dict[str, Any]] = {}
    for case in cases:
        codes = [code for code, _k, _l in option_lines(case.question)]
        tokens = [adapter.code_tokens(c) for c in codes]
        prompt = adapter.render(case.state, case.question)
        written = adapter.token_probs(
            prompt, [t for item in tokens for t in item.ids], Scoring(), codes
        ).content
        answer = adapter.score(case.state, case.question, prompt=prompt)
        probs = answer.probabilities
        top = max(probs, key=lambda k: probs[k])
        rows[case.id] = {
            "validity": answer.validity,
            "written_without_grammar": written,
            "top": top,
            "expected": case.expected,
            "right": top == case.expected,
        }
    validity = [r["validity"] for r in rows.values()]
    return {
        "style": asdict(style),
        "lowest_validity": min(validity),
        "mean_validity": sum(validity) / len(validity),
        "wrote_a_code_without_grammar": sum(
            _is_code(r["written_without_grammar"]) for r in rows.values()
        ),
        "known_right": sum(r["right"] for r in rows.values()),
        "asked": len(rows),
        "per_case": rows,
    }


def run_variants(
    server: RunningServer, cases: tuple[KnownCase, ...] = CASES, seed: int = 42
) -> dict[str, Any]:
    return {
        "kind": "decision-bench prompt variants",
        "made": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "build_reported": server.build_info,
        "default_instruction": INSTRUCTION,
        "styles": [try_style(server, style, cases, seed) for style in STYLES],
    }


def render_variants(data: dict[str, Any], model: str) -> str:
    lines = [
        f"# Prompt variants for adapter b: {model}",
        "",
        "An investigation, not a check. Validity is the share of the first token's probability "
        "on the answer letters; known answers are the ten invented cases (too few to choose a "
        "wording by).",
        "",
        "| Wording | Lowest validity | Mean validity | Wrote a letter without grammar | "
        "Known answers right |",
        "|---|---|---|---|---|",
    ]
    for row in data["styles"]:
        lines.append(
            f"| {row['style']['name']} | {row['lowest_validity']:.3g} | "
            f"{row['mean_validity']:.3f} | {row['wrote_a_code_without_grammar']} of "
            f"{row['asked']} | {row['known_right']} of {row['asked']} |"
        )
    lines += ["", "## Wordings", ""]
    for row in data["styles"]:
        s = row["style"]
        lines.append(
            f"- **{s['name']}**: instruction `{s['instruction']}`; system message "
            f"{'`' + s['system'] + '`' if s['system'] else '(none)'}; answer starts with "
            f"{'`' + s['prefill'] + '`' if s['prefill'] else '(nothing)'}"
        )
    for row in data["styles"]:
        lines += [
            "",
            f"## {row['style']['name']}",
            "",
            "| Case | Validity | Written without grammar | Top | Expected |",
            "|---|---|---|---|---|",
        ]
        for case, r in row["per_case"].items():
            written = r["written_without_grammar"].replace("|", "\\|").replace("\n", "\\n")
            lines.append(
                f"| {case} | {r['validity']:.3g} | `{written}` | {r['top']} | {r['expected']} |"
            )
    lines.append("")
    return "\n".join(lines)
