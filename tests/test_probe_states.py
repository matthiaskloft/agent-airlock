"""The judging of .github/probe_states.py (CI only; run there on real WSL)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from agent_airlock.hosts import windows_probe as wp

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("probe_states", ROOT / ".github" / "probe_states.py")
assert _spec is not None and _spec.loader is not None
ps = importlib.util.module_from_spec(_spec)
sys.modules["probe_states"] = ps
_spec.loader.exec_module(ps)

SAME_THEN_NEW = {"B": True, "C": False}


def test_a_probe_that_works_passes() -> None:
    verdicts = {"A": wp.STARTED, "B": wp.STARTED, "C": wp.REFUSED_SILENT}
    assert ps.judge(verdicts, SAME_THEN_NEW) == []
    assert ps.judge({**verdicts, "B": wp.INTEROP_LIVE}, SAME_THEN_NEW) == []


def test_a_refusal_with_interop_on_fails() -> None:
    """The false ok the test exists for: a refusal where interop is on, in A or in B."""
    for state in ("A", "B"):
        verdicts = {
            "A": wp.STARTED,
            "B": wp.STARTED,
            "C": wp.REFUSED_SILENT,
            state: wp.REFUSED_SILENT,
        }
        assert ps.judge(verdicts, SAME_THEN_NEW) != []


def test_not_run_is_never_enough() -> None:
    for state in ("A", "B", "C"):
        verdicts = {"A": wp.STARTED, "B": wp.STARTED, "C": wp.REFUSED_SILENT, state: wp.NOT_RUN}
        assert ps.judge(verdicts, SAME_THEN_NEW) != []


def test_the_restart_must_be_as_planned() -> None:
    verdicts = {"A": wp.STARTED, "B": wp.STARTED, "C": wp.REFUSED_SILENT}
    assert ps.judge(verdicts, {"B": False, "C": False}) != []  # B ran after a restart
    assert ps.judge(verdicts, {"B": True, "C": True}) != []  # C ran without one


def test_a_pass_on_a_newer_wsl_is_reported_for_recording() -> None:
    newer = (wp.CONFIRMED_WSL[0] + 1, 0, 0)
    assert ps.version_lines(newer, True) == [
        f"wsl_version={newer[0]}.0.0",
        "newer=true",
        "passed=true",
    ]
    assert ps.version_lines(wp.CONFIRMED_WSL, True)[1] == "newer=false"
    assert ps.version_lines(None, False) == ["wsl_version=unknown", "newer=false", "passed=false"]
