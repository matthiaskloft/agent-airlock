"""The mixed wording (`reworded-mixed`) put together from two finished runs, without a model.

A run of `reworded` and a run of `reworded-facts` with the same model, tables and settings
already hold every answer the mixed wording takes. This builds the result such a run would
have: **calculated, not run**, and marked so in its facts and reports. A real run may differ by
as much as the model differs from itself. Anything that is not the same in both runs, apart from
the questions and prompts, is refused.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Mapping
from typing import Any

from decision_bench.questions import (
    MIXED_WORDING,
    SMALL_GROUP,
    WORDINGS,
    Sent,
    fold_parts,
    grade_only,
    kit_grade,
    question_set,
    requests_of,
    take_answers,
)
from decision_bench.score import score
from decision_bench.server import REQUEST_TIMEOUT

DIFFERS = ("questions", "prompts")  # the two parts of a fingerprint that must differ
NEEDED = ("set of tables", "model file", "sheet", "pack", "tool code", "repeats", "look at")
SAME_RECORD = ("group", "type", "role", "truth", "reversed")


class MixError(ValueError):
    """The two files do not make a mixed result; the message says why."""


def _source(run: Mapping[str, Any]) -> str:
    """Which request of the mixed wording a result file can stand for."""
    if run.get("kind") != "decision-bench benchmark":
        raise MixError("both files must be results of finished benchmark runs, not partial ones")
    facts = run["facts"]
    for sent in requests_of(MIXED_WORDING):
        if facts.get("wording") == sent.wording and not facts.get("calculated"):
            if facts.get("questions") != WORDINGS[sent.wording]:
                raise MixError(f"{facts['run_name']} asked other questions than this version")
            return sent.name
    wordings = " and one of ".join(s.wording for s in requests_of(MIXED_WORDING))
    raise MixError(f"one run of {wordings} is needed")


def _check_finished(run: Mapping[str, Any]) -> None:
    unfinished = run["facts"].get("failure") or any(
        r["status"] != "too_long" and (r["status"] != "asked" or any(a is None for a in r["asks"]))
        for r in run["records"]
    )
    if unfinished:
        raise MixError(f"{run['facts']['run_name']} did not finish: go on with --resume first")


def _check_same(table: Mapping[str, Any], lines: Mapping[str, Any]) -> None:
    a, b = table["facts"].get("fingerprint") or {}, lines["facts"].get("fingerprint") or {}
    missing = [part for part in NEEDED if part not in a or part not in b]
    if missing:
        raise MixError(f"a file does not record its {', '.join(missing)}")
    for part in sorted((a.keys() | b.keys()) - set(DIFFERS)):
        if a.get(part) != b.get(part):
            raise MixError(f"the two runs were made with another {part}")
    if table["facts"]["backend"]["shown"] != lines["facts"]["backend"]["shown"]:
        raise MixError("the two runs did not run on the same backend")
    if [r["id"] for r in table["records"]] != [r["id"] for r in lines["records"]]:
        raise MixError("the two runs do not hold the same tables")
    for x, y in zip(table["records"], lines["records"], strict=True):
        differs = [k for k in SAME_RECORD if x.get(k) != y.get(k)]
        if differs:
            raise MixError(f"table {x['id']} has another {differs[0]} in the two runs")


def _slot(
    asks: Mapping[str, Mapping[str, Any]],
    said: list[dict[str, Any]],
    look_at: float,
    hold_at: float,
    expected: set[str],
) -> dict[str, Any]:
    first = next(iter(asks.values()))
    slot: dict[str, Any] = {
        "reversed": first["reversed"],
        "ok": all(a["ok"] for a in asks.values()),
        "seconds": sum(a["seconds"] for a in asks.values()),
    }
    if not slot["ok"]:
        name, failed = next((n, a) for n, a in asks.items() if not a["ok"])
        slot["error_kind"] = failed["error_kind"]
        slot["error"] = f"request {name}: {failed['error']}"
    else:
        answers, source = take_answers(
            MIXED_WORDING,
            {
                name: {q: p for q, p in a["answers"].items() if q != SMALL_GROUP}
                for name, a in asks.items()
            },
        )
        if set(answers) != expected:
            raise MixError("a run's answers are not those of its wording's questions")
        probs = fold_parts(answers)
        validity = [a["validity"] for a in asks.values() if a.get("validity") is not None]
        slot |= {
            "answers": probs,
            "grade": kit_grade(probs, look_at, hold_at),
            "grade_only": grade_only(probs),
            "validity": min(validity, default=None),
            "from": source,
        }
    slot["requests"] = said
    return slot


def _record(
    sent: tuple[Sent, ...],
    records: Mapping[str, Mapping[str, Any]],
    names: Mapping[str, str],
    facts: Mapping[str, Any],
    expected: set[str],
) -> dict[str, Any]:
    # the first request shows the table without computed lines, as a mixed run's record does
    out = copy.deepcopy(dict(records[sent[0].name]))
    tokens = {s.name: records[s.name]["tokens"] for s in sent}
    out["request_tokens"] = tokens
    out["tokens"] = max((n for n in tokens.values() if n is not None), default=None)
    if any(records[s.name]["status"] == "too_long" for s in sent):
        out["status"] = "too_long"  # a mixed run asks a table only if both prompts fit
        out["asks"] = [None] * len(out["asks"])
        return out
    slots = []
    for k in range(len(out["asks"])):
        asks = {s.name: records[s.name]["asks"][k] for s in sent}
        said = [
            {
                "name": s.name,
                "run": names[s.name],
                "shown": records[s.name].get("shown"),
                "seconds": asks[s.name]["seconds"],
                "ok": asks[s.name]["ok"],
            }
            for s in sent
        ]
        slots.append(_slot(asks, said, facts["look_at"], facts["hold_at"], expected))
    out["asks"] = slots
    return out


def combine(
    first: Mapping[str, Any], second: Mapping[str, Any], run_name: str, label: str = ""
) -> dict[str, Any]:
    """The mixed result from the two runs' files, in either order. `label` is the result's own:
    a source run's label is never taken over."""
    found = {_source(first): first, _source(second): second}
    sent = requests_of(MIXED_WORDING)
    if len(found) != len(sent):
        raise MixError(f"one run of {' and one of '.join(s.wording for s in sent)} is needed")
    runs = {s.name: found[s.name] for s in sent}
    for run in runs.values():
        _check_finished(run)
    table, lines = runs.values()
    _check_same(table, lines)

    facts = copy.deepcopy(dict(table["facts"]))
    names = {name: run["facts"]["run_name"] for name, run in runs.items()}
    # the questions whose answers a mixed run records: those of the request with every one
    expected = {q.id for q in question_set(10, wording=sent[-1].wording)}
    ids = [r["id"] for r in table["records"]]
    by_id = {name: {r["id"]: r for r in run["records"]} for name, run in runs.items()}
    records = [
        _record(sent, {name: by_id[name][i] for name in runs}, names, facts, expected) for i in ids
    ]

    prints = facts["fingerprint"]
    both = [run["facts"]["fingerprint"]["prompts"] for run in runs.values()]
    prints["prompts"] = hashlib.sha256(json.dumps(both).encode("utf-8")).hexdigest()
    prints["questions"] = facts["questions"] = WORDINGS[MIXED_WORDING]
    facts["wording"] = MIXED_WORDING
    facts["run_name"] = run_name
    facts["label"] = label
    facts["calculated"] = {"runs": names}
    facts["request_timeouts"] = sorted(
        {t for r in runs.values() for t in r["facts"].get("request_timeouts", [REQUEST_TIMEOUT])}
    )
    facts["started"] = min(run["facts"]["started"] for run in runs.values())
    facts["finished"] = max(run["facts"]["finished"] for run in runs.values())
    unverified = [
        run["facts"].get("sheet_verification") or {}
        for run in runs.values()
        if (run["facts"].get("sheet_verification") or {}).get("verified") is not True
    ]
    if unverified:
        facts["sheet_verification"] = {**unverified[0], "verified": False}
    return {
        "kind": "decision-bench benchmark",
        "facts": facts,
        "records": records,
        "scores": score(records, facts["types"]),
    }
