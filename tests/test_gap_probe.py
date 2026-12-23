"""The judging of .github/gap_probe.py (CI only; run there on real WSL)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("gap_probe", ROOT / ".github" / "gap_probe.py")
assert _spec is not None and _spec.loader is not None
gp = importlib.util.module_from_spec(_spec)
sys.modules["gap_probe"] = gp
_spec.loader.exec_module(gp)

EARLY = "sample s=,/mnt/wsl c=0 h=0 m=0 m2=0 c2=0 s2=,/mnt/wsl end"
LATE = "sample s=none c=1 h=1 m=1 m2=1 c2=1 s2=none end"


def result(samples: str, lurker: str = "lurker c=0 h=0 m=0 end", ended: bool = True) -> object:
    r = gp.Result(gp.parse(samples, "sample"), gp.parse(lurker, "lurker"), ended, -9)
    return r


def test_a_gated_run_passes() -> None:
    assert gp.judge_gated(result(f"{EARLY}\n{LATE}\nsample s=none c=0 h=0 m=0 m2=1 cut")) == []


def test_a_look_cut_short_is_ignored() -> None:
    assert gp.parse("sample c=1 h=1 m=0 m2=0", "sample") == []


def test_the_home_seen_between_its_mount_and_the_marker_passes() -> None:
    """The look of a real run that the earlier rule failed: every share was gone already."""
    look = "sample s=none c=1 h=1 m=0 m2=0 c2=1 s2=none end"
    assert gp.judge_gated(result(f"{look}\n{LATE}")) == []
    assert len(gp.between(gp.parse(f"{look}\n{EARLY}\n{LATE}", "sample"))) == 1


@pytest.mark.parametrize("seen", ["c=1 h=1", "c=0 h=1", "c=1 h=0"])
def test_the_home_seen_while_a_share_is_mounted_fails(seen: str) -> None:
    look = f"sample s=,/mnt/wsl {seen} m=0 m2=0 c2=1 s2=none end"
    bad = gp.judge_gated(result(f"{look}\n{LATE}"))
    assert any("while a share was mounted" in b for b in bad)


def test_a_look_that_saw_a_share_and_lived_to_see_the_credentials_fails() -> None:
    look = "sample s=,/mnt/wsl c=0 h=0 m=0 m2=0 c2=1 s2=none end"
    bad = gp.judge_gated(result(f"{look}\n{LATE}"))
    assert any("while a share was mounted" in b for b in bad)


def test_the_home_seen_by_the_lurker_before_the_marker_fails() -> None:
    bad = gp.judge_gated(result(f"{EARLY}\n{LATE}", "lurker c=1 h=1 m=0 end"))
    assert any("the lurker saw the home" in b for b in bad)


def test_a_sample_reads_the_shares_before_the_home_and_the_marker_after_it() -> None:
    first_share = gp.SAMPLE.index("mountpoint")
    home = gp.SAMPLE.index(gp.CREDENTIALS)
    marker = gp.SAMPLE.index(gp.agent_room.READY_PATH)
    assert first_share < home < marker


def test_a_run_that_never_hit_the_gap_fails() -> None:
    assert any("gap was not hit" in b for b in gp.judge_gated(result(LATE)))


def test_a_share_after_the_marker_fails() -> None:
    bad = gp.judge_gated(result(f"{EARLY}\nsample s=none c=1 h=1 m=1 m2=1 c2=1 s2=,/mnt/wslg end"))
    assert any("share still mounted" in b for b in bad)


def test_a_surviving_lurker_fails() -> None:
    bad = gp.judge_gated(result(f"{EARLY}\n{LATE}", ended=False))
    assert bad == ["the lurker outlived the boot script's last step"]
    seen = gp.judge_gated(
        result(f"{EARLY}\n{LATE}", "lurker c=0 h=0 m=0 end\nlurker c=1 h=1 m=1 end")
    )
    assert any("the lurker saw the home" in b for b in seen)


def test_the_counter_test_needs_an_early_look_at_the_credentials() -> None:
    assert (
        gp.judge_counter(result("sample s=,/mnt/wsl c=1 h=2 m=0 m2=0 c2=1 s2=,/mnt/wsl end")) == []
    )
    assert gp.judge_counter(result(EARLY)) != []
