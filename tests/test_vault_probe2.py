"""The judging of .github/vault_probe2.py (CI only; run there on real WSL)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("vault_probe2", ROOT / ".github" / "vault_probe2.py")
assert _spec is not None and _spec.loader is not None
vp = importlib.util.module_from_spec(_spec)
sys.modules["vault_probe2"] = vp
_spec.loader.exec_module(vp)


def test_a_line_still_being_written_is_left_out() -> None:
    assert vp.read_log("attached=1\nvolume=a=b\nrea") == {"attached": "1", "volume": "a=b"}


def test_a_drive_is_found_by_source_or_path_option_wherever_it_is_mounted() -> None:
    by_source = "mnt:[1]|99 61 0:52 / /data ro - 9p V:\\134 ro,dirsync"
    by_option = "mnt:[2]|98 61 0:53 / /x ro - virtiofs drives rw,path=V:\\134"
    other = "mnt:[1]|97 61 0:54 / /mnt/c rw - 9p C:\\134 rw"
    found = vp.drive_lines("\n".join((by_source, other, by_option)), "V")
    assert found == [by_source, by_option]
    assert vp.namespaces(found) == ["mnt:[1]", "mnt:[2]"]


def test_utf16_of_wsl_and_utf8_from_inside_are_both_read() -> None:
    assert vp.decode("airlock\r\n".encode("utf-16-le")) == "airlock"
    assert vp.decode(b"airlock\n") == "airlock"


def test_one_no_stays_a_no() -> None:
    tally = vp.Tally()
    tally.answer("name", False, "")
    tally.answer("name", True, "")
    assert tally.answers == {"name": False}


def test_a_quote_in_a_path_stays_inside_the_string() -> None:
    assert vp.quoted("a'b") == "'a''b'"
