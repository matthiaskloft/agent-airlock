"""agent_room.PRIVILEGED_SCRIPT on real files of a temporary folder (no privilege needed: the
files are the test user's own)."""

from __future__ import annotations

import contextlib
import io
import os
import stat
import sys
import types
from collections.abc import Callable
from pathlib import Path

import pytest

from agent_airlock.hosts import agent_room

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the scripts run on Linux hosts")

SET_UID = 0o4755


def program(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"#!/bin/sh\n")
    path.chmod(SET_UID)
    return path


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def strip(
    monkeypatch: pytest.MonkeyPatch, top: Path, at: str, then: Callable[[], None]
) -> tuple[str, BaseException | None]:
    """The script's "strip" on `top`; `then` runs once, right before its first call of os.<at>."""
    fake = types.SimpleNamespace(**vars(os))
    real = getattr(os, at)
    pending = [then]

    def hooked(*args: object, **kwargs: object) -> object:
        if pending:
            pending.pop()()
        return real(*args, **kwargs)

    setattr(fake, at, hooked)
    out = io.StringIO()
    raised: BaseException | None = None
    with monkeypatch.context() as m:
        m.setattr("sys.argv", ["-c", "--top", str(top), "strip"])
        m.setitem(sys.modules, "os", fake)
        with contextlib.redirect_stdout(out):
            try:
                exec(agent_room.PRIVILEGED_SCRIPT, {"__name__": "__main__"})
            except SystemExit as stop:
                raised = stop
    assert not pending, "the moment the test is about never came"
    return out.getvalue(), raised


def test_the_cleanup_strips_and_lists(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prog = program(tmp_path / "top" / "below" / "prog")
    out, raised = strip(monkeypatch, tmp_path / "top", "getxattr", lambda: None)
    assert raised is None and out == f"privileged 0o4755 {prog}\nscanned 1\n"
    assert mode(prog) == 0o755


@pytest.mark.parametrize("what", ["file", "folder"])
def test_the_cleanup_changes_only_the_file_it_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    prog = program(tmp_path / "top" / "below" / "prog")
    other = program(tmp_path / "other" / "prog")
    checked = tmp_path / "checked"  # a second name of the checked file, outside the top
    os.link(prog, checked)
    inode = other.stat().st_ino

    def exchange() -> None:
        if what == "file":
            os.replace(other, prog)
        else:
            os.rename(prog.parent, tmp_path / "aside")
            os.rename(other.parent, prog.parent)

    _, raised = strip(monkeypatch, tmp_path / "top", "getxattr", exchange)
    assert raised is None
    assert prog.stat().st_ino == inode and mode(prog) == SET_UID  # the other file, as it was
    assert mode(checked) == 0o755


@pytest.mark.parametrize("what", ["link", "another file"])
def test_a_file_that_is_not_the_one_listed_stops_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    prog = program(tmp_path / "top" / "prog")
    other = program(tmp_path / "other" / "prog")

    def exchange() -> None:
        if what == "link":
            prog.unlink()
            prog.symlink_to(other)
        else:
            os.replace(other, prog)

    out, raised = strip(monkeypatch, tmp_path / "top", "open", exchange)
    assert isinstance(raised, SystemExit) and str(raised.code).startswith("unreadable: ")
    assert "scanned" not in out
    assert mode(prog) == SET_UID  # the other file, by whichever name
