"""Compare two check runs on the same cases: quantised file against BF16, or graphics chip
against processor. Reports the largest probability difference and every change of the top
answer, and ends in pass, look or fail like a check.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Literal

from decision_bench import __version__

Mode = Literal["quant", "backend"]
TOLERANCE = {"pass_at_most": 0.02, "look_at_most": 0.10}

MODES: dict[str, dict[str, str]] = {
    "quant": {
        "title": "Quantised file against unquantised (BF16) file",
        "a": "quantised file",
        "b": "BF16 file",
        "what": "The same cases, the same build and backend, once with the quantised file and "
        "once with the unquantised BF16 file of the same model.",
        "fail": "The quantised file gives answers that differ beyond the tolerance from the "
        "unquantised one: the quantised file is unusable (design 9.7).",
    },
    "backend": {
        "title": "Graphics chip against processor",
        "a": "graphics chip",
        "b": "processor",
        "what": "The same cases and the same model file, once on the graphics chip and once on "
        "the processor alone.",
        "fail": "The graphics chip gives answers that differ beyond the tolerance from the "
        "processor: use this model on the processor only (design 9.7).",
    },
}


class CompareError(Exception):
    """The two runs cannot be compared; the message says why."""


def _top(probs: dict[str, float]) -> str:
    return max(probs, key=lambda k: probs[k])


def _usable(run: dict[str, Any], side: str) -> None:
    if run.get("kind") != "decision-bench check":
        raise CompareError(f"{side} is not the JSON result of a check run")
    statuses = {c.get("id"): c.get("status") for c in run.get("checks", [])}
    for needed in ("file", "server"):
        if statuses.get(needed) != "pass":
            raise CompareError(
                f"{side}: check '{needed}' did not pass, so its answers do not count"
            )
    if not run.get("answers"):
        raise CompareError(f"{side} has no answers")


def compare_runs(mode: Mode, a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    _usable(a, "the first run")
    _usable(b, "the second run")
    sa, sb = a["facts"]["sheet"], b["facts"]["sheet"]
    ba, bb = a["facts"].get("build_reported"), b["facts"].get("build_reported")
    if ba != bb:
        raise CompareError(f"the runs used different builds ({ba} and {bb})")
    if sa["kind"] != sb["kind"]:
        raise CompareError("the runs used different kinds of model")
    if mode == "quant":
        if sa["repository"] != sb["repository"]:
            raise CompareError("the files are from different repositories")
        if sa["sha256"] == sb["sha256"]:
            raise CompareError("both runs used the same file")
        if sb["quantisation"].upper() != "BF16":
            raise CompareError("the second run must use the BF16 file")
        if a["facts"].get("backend") != b["facts"].get("backend"):
            raise CompareError("the runs used different backends")
    elif sa["sha256"] != sb["sha256"]:
        raise CompareError("the runs used different model files")
    if a["answers"].keys() != b["answers"].keys():
        raise CompareError("the runs asked different cases")

    worst = 0.0
    changes = []
    per_case = {}
    for case, pa in a["answers"].items():
        pb = b["answers"][case]
        if pa.keys() != pb.keys():
            raise CompareError(f"case {case} has different answer keys")
        diff = max(abs(pa[k] - pb[k]) for k in pa)
        worst = max(worst, diff)
        ta, tb = _top(pa), _top(pb)
        per_case[case] = {"max_difference": diff, "top_a": ta, "top_b": tb}
        if ta != tb:
            changes.append(case)

    if worst > TOLERANCE["look_at_most"]:
        status = "fail"
    elif worst > TOLERANCE["pass_at_most"] or changes:
        status = "look"
    else:
        status = "pass"
    info = MODES[mode]
    meaning = {
        "pass": f"Within the tolerance (largest difference {worst:.3g}) and no top answer changed.",
        "look": f"Largest difference {worst:.3g}; top answer changed in "
        f"{len(changes)} case(s). Look at those cases before relying on the "
        f"{info['a']}.",
        "fail": info["fail"] + f" Largest difference {worst:.3g}.",
    }[status]
    return {
        "kind": "decision-bench compare",
        "mode": mode,
        "title": info["title"],
        "what": info["what"],
        "status": status,
        "meaning": meaning,
        "tool_version": __version__,
        "made": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "build": ba,
        "a": {
            "role": info["a"],
            "file": sa["file"],
            "sha256": sa["sha256"],
            "backend": a["facts"].get("backend"),
            "label": a["facts"].get("label", ""),
        },
        "b": {
            "role": info["b"],
            "file": sb["file"],
            "sha256": sb["sha256"],
            "backend": b["facts"].get("backend"),
            "label": b["facts"].get("label", ""),
        },
        "max_difference": worst,
        "top_answer_changed": changes,
        "per_case": per_case,
        "tolerance": TOLERANCE,
    }
