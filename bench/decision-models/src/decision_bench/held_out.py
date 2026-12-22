"""Judging a run on tables that had no part in choosing how it is judged.

The per-question score needs harmless tables to set each question's scale and the cutoff. Here
they come from an earlier run of the same setup (the screening), and every group that run asked
is taken out of the run that is judged. Harmless tables of different groups can be the very same
table, so every table that looks exactly like one the earlier run asked is taken out as well. So
nothing is set on the tables it is judged on. Tables of one kind are still alike.

The earlier run must match in everything that shapes an answer: model file, sheet, questions,
pack, server program and machine settings. The tool's own code usually differs between the two
runs, so it is reported, and the tables both runs asked in the same order of options serve as a
check: the same setup gives nearly the same answers. If they differ by more than `TOLERANCE`, or
the code differs and no table can be checked, the earlier run is refused.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from decision_bench.questions import yes_answers

SAME_SETUP = (
    "model file",
    "sheet",
    "questions",
    "pack",
    "server program",
    "machine",
    "threads",
    "gpu layers",
)

TOLERANCE = 0.05  # in probability; the same setup repeats itself far more closely than this


class CalibrationError(ValueError):
    """No earlier run fits, or nothing is left to judge."""


@dataclass(frozen=True)
class HeldOut:
    run: dict[str, Any]  # without the groups the earlier run asked
    calibrate_on: list[dict[str, Any]]
    facts: dict[str, Any]


def _setup(run: Mapping[str, Any]) -> dict[str, Any]:
    prints = run["facts"].get("fingerprint") or {}
    missing = [part for part in SAME_SETUP if part not in prints]
    if missing:
        name = run["facts"]["run_name"]
        raise CalibrationError(f"{name} does not record its {', '.join(missing)}")
    return {part: prints[part] for part in SAME_SETUP}


def _shared_answers(
    a: Sequence[Mapping[str, Any]], b: Sequence[Mapping[str, Any]]
) -> tuple[int, float | None]:
    """How many tables both runs answered with the same order of options, in whichever repeat,
    and the largest difference between two yes-probabilities on them."""

    def by_order(
        records: Sequence[Mapping[str, Any]],
    ) -> dict[tuple[str, bool], dict[str, float]]:
        found: dict[tuple[str, bool], dict[str, float]] = {}
        for r in records:
            for ask in r["asks"]:
                if ask is not None and ask["ok"]:
                    found.setdefault((r["id"], bool(ask["reversed"])), yes_answers(ask["answers"]))
        return found

    ours, theirs = by_order(a), by_order(b)
    shared = ours.keys() & theirs.keys()
    gaps = [abs(p - theirs[key][q]) for key in shared for q, p in ours[key].items()]
    return len({table for table, _ in shared}), max(gaps, default=None)


def hold_out(run: Mapping[str, Any], earlier: Sequence[Mapping[str, Any]]) -> HeldOut:
    ours = _setup(run)
    name = run["facts"]["run_name"]
    fitting = [e for e in earlier if _setup(e) == ours]
    if len(fitting) != 1:
        raise CalibrationError(
            f"{name} needs one earlier run of the same setup, not {len(fitting)}"
        )
    before = fitting[0]
    if before["facts"]["run_name"] == name:
        raise CalibrationError(f"{name} cannot be calibrated on itself")
    # every group the earlier run chose, also one whose tables it did not reach
    used = {r["group"] for r in before["records"]}
    unnamed = [r for r in (*run["records"], *before["records"]) if "shown" not in r]
    if unnamed:
        raise CalibrationError(
            f"{len(unnamed)} tables have no fingerprint, so equal tables in {name} and its earlier "
            "run cannot be found"
        )
    seen = {r["shown"] for r in before["records"]}
    others = [r for r in run["records"] if r["group"] not in used]
    left = [r for r in others if r["shown"] not in seen]
    if not left:
        raise CalibrationError(f"{name} has no table outside the groups of its earlier run")
    shared, gap = _shared_answers(run["records"], before["records"])
    prints = run["facts"]["fingerprint"], before["facts"]["fingerprint"]
    same_code = prints[0].get("tool code") == prints[1].get("tool code")
    if gap is None and not same_code:
        raise CalibrationError(
            f"{name} and its earlier run were made by different versions of this tool, and no "
            "table was asked in both in the same way to check that they still agree"
        )
    if gap is not None and gap > TOLERANCE:
        raise CalibrationError(
            f"{name} and its earlier run differ by up to {gap:.3f} in the answers to the same "
            f"tables (at most {TOLERANCE} is accepted): not the same setup"
        )
    return HeldOut(
        {**run, "records": left},
        list(before["records"]),
        {
            "run": before["facts"]["run_name"],
            "tables_left": len(left),
            "tables_left_out": len(run["records"]) - len(others),
            "equal_tables_left_out": len(others) - len(left),
            "same_tool_code": same_code,
            "shared_tables": shared,
            "largest_difference": gap,
        },
    )


def sentence(facts: Mapping[str, Any]) -> str:
    text = (
        f"scale and cutoff of *each question on its own scale* come from the earlier run "
        f"`{facts['run']}`. Left out of everything here: {facts['tables_left_out']} tables of "
        f"groups that run asked, and {facts['equal_tables_left_out']} that look exactly like one "
        f"of its tables. {facts['tables_left']} tables remain, among them kinds only a guess finds "
        "and plain twins, which the table above does not count."
    )
    if not facts["same_tool_code"]:
        text += " The two runs were made by different versions of this tool."
    if facts["largest_difference"] is None:
        return text + " No table was asked in both runs in the same way, so that is unchecked."
    return text + (
        f" On the {facts['shared_tables']} tables asked in both runs in the same way, no "
        f"yes-probability differs by more than {facts['largest_difference']:.3f}."
    )
