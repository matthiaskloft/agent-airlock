"""The judging of .github/vault_probe.py (CI only; run there on real WSL)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("vault_probe", ROOT / ".github" / "vault_probe.py")
assert _spec is not None and _spec.loader is not None
vp = importlib.util.module_from_spec(_spec)
sys.modules["vault_probe"] = vp
_spec.loader.exec_module(vp)

ROOTFS = "61 45 8:32 / / rw,relatime - ext4 /dev/sdc rw"
VAULT = f"99 61 0:52 / {vp.MOUNT} ro,nosuid - 9p V:\\134 ro,dirsync"


def test_only_mounts_at_or_below_the_path_are_found() -> None:
    near = VAULT.replace(vp.MOUNT, vp.MOUNT + "-old")
    below = VAULT.replace(vp.MOUNT, vp.MOUNT + "/data")
    assert vp.mounts_at("\n".join((ROOTFS, near, VAULT, below)), vp.MOUNT) == [VAULT, below]


def test_a_windows_mount_is_known_by_its_type_wherever_it_is() -> None:
    elsewhere = "7 61 0:9 / /tmp/x rw shared:4 - virtiofs drive rw"
    assert vp.windows_mounts("\n".join((ROOTFS, VAULT, elsewhere))) == [VAULT, elsewhere]


def test_a_mount_is_new_by_what_it_is_not_by_its_number() -> None:
    renumbered = ROOTFS.replace("61 45", "71 55")
    assert vp.new_lines([ROOTFS], [renumbered, VAULT]) == [VAULT]


def test_swap_is_seen_below_the_heading() -> None:
    heading = "Filename\tType\tSize\tUsed\tPriority\n"
    assert not vp.swap_in_use(heading)
    assert vp.swap_in_use(heading + "/dev/sdb partition 4194304 0 -2\n")


def test_one_no_stays_a_no_and_an_unanswered_question_is_open() -> None:
    results = vp.Results()
    for name in vp.NEEDED[1:]:
        results.answer(name, True, "")
    assert results.open() == [vp.NEEDED[0]]
    results.answer(vp.NEEDED[1], False, "")
    results.answer(vp.NEEDED[1], True, "")
    assert results.open() == list(vp.NEEDED[:2])
