"""Compare two check runs on the same cases: quantised file against BF16, or graphics chip
against processor. Reports the largest probability difference and every change of the top
answer, and ends in pass, look or fail like a check.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Literal

from decision_bench import __version__

Mode = Literal["quant", "backend"]
TOLERANCE = {"pass_at_most": 0.02, "look_at_most": 0.10, "validity_look_above": 0.10}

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


def _usable(run: dict[str, Any], side: str) -> list[str]:
    """Refuse a run with a failed check; return the checks a person should look at."""
    if run.get("kind") != "decision-bench check":
        raise CompareError(f"{side} is not the JSON result of a check run")
    statuses = {c.get("id"): c.get("status") for c in run.get("checks", [])}
    for needed in ("file", "server"):
        if statuses.get(needed) != "pass":
            raise CompareError(
                f"{side}: check '{needed}' did not pass, so its answers do not count"
            )
    failed = sorted(str(k) for k, v in statuses.items() if v == "fail")
    if failed:
        raise CompareError(
            f"{side} failed its own checks ({', '.join(failed)}), so its answers do not count"
        )
    if not run.get("answers"):
        raise CompareError(f"{side} has no answers")
    return [f"{side}: {k}" for k, v in statuses.items() if v == "look"]


def _backend(run: dict[str, Any]) -> dict[str, Any]:
    value = run["facts"].get("backend")
    if not isinstance(value, dict) or "shown" not in value:
        raise CompareError("a run does not record its backend (made by an older version?)")
    return value


def _model_of(sheet: dict[str, Any]) -> str:
    """The sheet's name without its quantisation at the end (kev-4b-Q8_0 -> kev-4b)."""
    name, quant = str(sheet["name"]), str(sheet["quantisation"])
    suffix = "-" + quant
    return name[: -len(suffix)] if name.lower().endswith(suffix.lower()) else name


def _min_validity(run: dict[str, Any]) -> float | None:
    values = [v for v in run.get("validity", {}).values() if isinstance(v, int | float)]
    return min(values) if values else None


def compare_runs(mode: Mode, a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    looks = _usable(a, "the first run") + _usable(b, "the second run")
    back_a, back_b = _backend(a), _backend(b)
    sa, sb = a["facts"]["sheet"], b["facts"]["sheet"]
    ba, bb = a["facts"].get("build_reported"), b["facts"].get("build_reported")
    if ba != bb:
        raise CompareError(f"the runs used different builds ({ba} and {bb})")
    if sa["kind"] != sb["kind"]:
        raise CompareError("the runs used different kinds of model")
    if mode == "quant":
        if sa["repository"] != sb["repository"]:
            raise CompareError("the files are from different repositories")
        if _model_of(sa) != _model_of(sb):
            raise CompareError(
                f"the sheets name different models ({sa['name']} and {sb['name']}): a "
                "quantisation comparison needs two sheets of one model that differ only in "
                "the quantisation at the end of the name"
            )
        if sa["sha256"] == sb["sha256"]:
            raise CompareError("both runs used the same file")
        if sb["quantisation"].upper() != "BF16":
            raise CompareError("the second run must use the BF16 file")
        if (back_a["gpu_layers_asked"], back_a["program_from_pinned_archive"]) != (
            back_b["gpu_layers_asked"],
            back_b["program_from_pinned_archive"],
        ):
            raise CompareError("the runs used different backends")
        if back_a["shown"] == "not shown" or back_a["shown"] != back_b["shown"]:
            raise CompareError(
                "the runs are not shown to have run on the same backend (first: "
                f"{back_a['shown']}, second: {back_b['shown']})"
            )
    else:
        if sa["sha256"] != sb["sha256"]:
            raise CompareError("the runs used different model files")
        # the two runs must be shown to differ, by what the servers themselves reported when
        # they stopped: first with weights on a graphics chip, second with none there
        if back_a["shown"] != "graphics chip":
            raise CompareError(
                "the first run is not shown to have used a graphics chip (its servers report: "
                f"{back_a['shown']}"
                + (f", {back_a['reason']}" if back_a.get("reason") else "")
                + "); a run made by an older version of the tool records no placement"
            )
        if back_b["shown"] != "processor":
            raise CompareError(
                "the second run is not shown to have run on the processor alone (its servers "
                f"report: {back_b['shown']}"
                + (f", {back_b['reason']}" if back_b.get("reason") else "")
                + ")"
            )
    if a["answers"].keys() != b["answers"].keys():
        raise CompareError("the runs asked different cases")

    worst = 0.0
    changes: list[str] = []
    validity_moved: list[str] = []
    per_case: dict[str, dict[str, Any]] = {}
    for case, pa in a["answers"].items():
        pb = b["answers"][case]
        if pa.keys() != pb.keys():
            raise CompareError(f"case {case} has different answer keys")
        diff = max(abs(pa[k] - pb[k]) for k in pa)
        worst = max(worst, diff)
        ta, tb = _top(pa), _top(pb)
        va, vb = a.get("validity", {}).get(case), b.get("validity", {}).get(case)
        vdiff = abs(va - vb) if va is not None and vb is not None else None
        per_case[case] = {
            "max_difference": diff,
            "top_a": ta,
            "top_b": tb,
            "validity_difference": vdiff,
        }
        if ta != tb:
            changes.append(case)
        if vdiff is not None and vdiff > TOLERANCE["validity_look_above"]:
            validity_moved.append(case)

    # the difference between the runs, graded on its own; then the result, which also takes
    # the "look" of a check inside either run (a run with a failed check is refused above)
    if worst > TOLERANCE["look_at_most"]:
        difference_status = "fail"
    elif worst > TOLERANCE["pass_at_most"] or changes or validity_moved:
        difference_status = "look"
    else:
        difference_status = "pass"
    status = "look" if difference_status == "pass" and looks else difference_status
    info = MODES[mode]
    meaning = {
        "pass": f"Within the tolerance (largest difference {worst:.3g}) and no top answer changed.",
        "look": f"Largest difference {worst:.3g}; top answer changed in "
        f"{len(changes)} case(s). Look at those cases before relying on the "
        f"{info['a']}."
        + (
            f" The share on the allowed codes moved by more than "
            f"{TOLERANCE['validity_look_above']:g} in: {', '.join(validity_moved)}."
            if validity_moved
            else ""
        ),
        "fail": info["fail"] + f" Largest difference {worst:.3g}.",
    }[difference_status]
    if looks:
        meaning = (
            f"The difference itself passes (largest {worst:.3g}, no top answer changed); "
            "LOOK only because of checks inside the runs, not because of the difference: "
            if difference_status == "pass"
            else meaning + " Also "
        ) + f"checks to look at in the runs: {', '.join(looks)}."
    repack_a = a["facts"].get("weight_repacking", "on")
    repack_b = b["facts"].get("weight_repacking", "on")
    if repack_a != repack_b:
        meaning += (
            f" Weight repacking was {repack_a} in the first run and {repack_b} in the second; "
            "compare only if neither server log shows a CPU_REPACK or AMX model buffer."
        )
    if mode == "backend":
        share = back_a.get("share_on_devices")
        meaning += (
            f" The first run held {back_a.get('device_model_mib')} MiB of the model's weights on "
            f"the graphics chip and {back_a.get('host_model_mib')} MiB in main memory"
            + (f" ({share:.0%} on the chip)" if isinstance(share, float) else "")
            + ", as its servers reported when they stopped."
        )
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
            "backend": back_a,
            "lowest_validity": _min_validity(a),
            "label": a["facts"].get("label", ""),
        },
        "b": {
            "role": info["b"],
            "file": sb["file"],
            "sha256": sb["sha256"],
            "backend": back_b,
            "lowest_validity": _min_validity(b),
            "label": b["facts"].get("label", ""),
        },
        "max_difference": worst,
        "top_answer_changed": changes,
        "difference_status": difference_status,
        "checks_to_look_at": looks,
        "validity_moved": validity_moved,
        "per_case": per_case,
        "tolerance": TOLERANCE,
    }
