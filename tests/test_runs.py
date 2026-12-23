"""Attacks on the start and end of a run (docs/formats.md, sections 6 and 9): a second start, a
kit stopped in between, two writers in real processes, forged, torn and reordered lines, and
ledgers from before vault labels and starts. Invented data only."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from test_binding import (
    COMMIT,
    IMAGE,
    REAL,
    T0,
    VAULT,
    Clock,
    approve,
    changed,
    check,
    config,
    lines_of,
    rechain,
    record,
    start,
)

from agent_airlock import binding, ledger
from agent_airlock.binding import BindingError
from agent_airlock.ledger import LedgerError

pytestmark = pytest.mark.usefixtures("approvals_without_preview")


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "ledger.jsonl"


@pytest.fixture
def clock() -> Clock:
    return Clock()


def end(path: Path, clock: Clock, seq: int, outcome: str = "failed") -> ledger.Entry:
    return binding.end_run(path, start=seq, outcome=outcome, by="runner", now=clock())


# Start and end ---------------------------------------------------------------------------------


@pytest.mark.parametrize("outcome", ledger.OUTCOMES)
def test_every_end_leaves_the_approval_used(path: Path, clock: Clock, outcome: str) -> None:
    approve(path, clock)
    begun = start(path, clock)
    ended = end(path, clock, begun.seq, outcome)
    assert (ended.outcome, ended.start, ended.decision) == (outcome, 2, "refused")
    assert (ended.file, ended.sha256, ended.commit, ended.image) == ("", "", "", "")
    assert binding.find_open_run(path) is None
    with pytest.raises(LedgerError, match=r"^approval_used$"):
        start(path, clock)


@pytest.mark.parametrize("outcome", ["", "Failed", "failed: no such file", None, 1])
def test_an_outcome_is_from_the_list(path: Path, clock: Clock, outcome: Any) -> None:
    approve(path, clock)
    start(path, clock)
    with pytest.raises(LedgerError, match=r"^(bad_outcome|bad_keys)$"):
        end(path, clock, 2, outcome)
    assert binding.find_open_run(path) is not None


def test_an_open_run_stops_every_later_start_until_closed(path: Path, clock: Clock) -> None:
    approve(path, clock)
    approve(path, clock, vault="rehearsal")
    begun = start(path, clock)
    before = path.read_bytes()
    for kw in ({}, {"approval": 2, "vault": "rehearsal"}):
        with pytest.raises(LedgerError, match=r"^run_open$"):
            start(path, clock, **kw)
    assert path.read_bytes() == before
    assert binding.find_open_run(path) == begun
    end(path, clock, begun.seq, "closed_by_person")
    assert start(path, clock, approval=2, vault="rehearsal").seq == 5


def test_a_run_ends_once(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    for call in (
        lambda: end(path, clock, 2),
        lambda: binding.record_run(path, config(), REAL, file="e.tsv", start=2, by="runner"),
    ):
        with pytest.raises((LedgerError, BindingError), match=r"^no_open_run$"):
            call()
    assert len(ledger.verify(path)) == 3


def test_a_rehearsal_approval_starts_nothing_on_another_vault(path: Path, clock: Clock) -> None:
    approve(path, clock, vault="rehearsal")
    before = path.read_bytes()
    for vault in (VAULT, "rehearsal2", "rehearsa"):
        with pytest.raises(LedgerError, match=r"^vault_differs$"):
            start(path, clock, vault=vault)
    assert path.read_bytes() == before
    assert record(path, clock, vault="rehearsal").vault == "rehearsal"


# Forged, torn and reordered lines --------------------------------------------------------------


def test_an_end_without_a_start_is_refused(path: Path, clock: Clock) -> None:
    approve(path, clock)
    with pytest.raises(LedgerError, match=r"^no_open_run$"):
        end(path, clock, 1)
    # Written by hand: an end that names the approval line as its start.
    record(path, clock)
    lines = lines_of(path)
    rechain(path, [lines[0], json.dumps({**json.loads(lines[2]), "seq": 2, "start": 1}).encode()])
    with pytest.raises(LedgerError, match=r"^line 2: no_open_run$"):
        ledger.verify(path)


def test_a_run_of_the_old_form_cannot_stand_in_for_a_start(path: Path, clock: Clock) -> None:
    """Dropping `start` and `vault` makes an old line, which an approval with a label refuses."""
    approve(path, clock)
    record(path, clock)
    lines = lines_of(path)
    old = json.loads(lines[2])
    del old["start"], old["vault"]
    rechain(path, [lines[0], json.dumps({**old, "seq": 2}).encode()])
    with pytest.raises(LedgerError, match=r"^line 2: vault_differs$"):
        ledger.verify(path)


@pytest.mark.parametrize(
    ("order", "code"),
    [
        ([1, 0, 2], "line 1: bad_approval"),  # the start before its approval
        ([0, 2, 1], "line 2: bad_start"),  # the end before its start
        ([0, 1, 1], "line 3: run_open"),  # the start twice
        ([0, 1, 2, 2], "line 4: no_open_run"),  # the end twice
        ([0, 1, 2, 1], "line 4: approval_used"),  # the start again after the end
        ([0, 2], "line 2: bad_start"),  # the start cut out
    ],
)
def test_reordered_lines_with_a_rewritten_chain(
    path: Path, clock: Clock, order: list[int], code: str
) -> None:
    approve(path, clock)
    record(path, clock)
    lines = lines_of(path)
    moved = [
        json.dumps({**json.loads(lines[i]), "seq": n + 1, "time": "2031-01-01T00:00:00Z"}).encode()
        for n, i in enumerate(order)
    ]
    rechain(path, moved)
    with pytest.raises(LedgerError, match=rf"^{code}$"):
        ledger.verify(path)


def test_a_torn_start_blocks_everything(path: Path, clock: Clock) -> None:
    """Part of the start reached the disk: nothing is written and nothing passes until a person
    has looked."""
    approve(path, clock)
    start(path, clock)
    data = path.read_bytes()[:-20]
    path.write_bytes(data)
    for call in (
        lambda: start(path, clock),
        lambda: approve(path, clock, vault="rehearsal"),
        lambda: binding.find_open_run(path),
        lambda: end(path, clock, 2),
        lambda: check(path),
    ):
        with pytest.raises(LedgerError, match=r"^line 2: torn_last_line$"):
            call()
    assert path.read_bytes() == data


def test_cutting_off_a_start_frees_the_approval(path: Path, clock: Clock) -> None:
    """What the ledger does not detect without a head stored elsewhere (section 6)."""
    approve(path, clock)
    start(path, clock)
    path.write_bytes(lines_of(path)[0] + b"\n")
    assert start(path, clock).approval == 1


# Ledgers from before vault labels and starts ---------------------------------------------------


def old_ledger(path: Path, *, with_run: bool = True) -> bytes:
    """Lines as the kit wrote them before: an approval without a label, a run without a start."""
    bound = binding.binding_of(config(), approval_shape(), COMMIT)
    hashes = {name: getattr(bound, name) for name in ledger.BINDING_FIELDS}
    base = {
        "direction": "internal", "commit": COMMIT, "decision": "approved", "by": "tester",
        "time": "2030-01-01T00:00:00Z", **hashes,
    }  # fmt: skip
    lines = [
        {**base, "seq": 1, "purpose": "approval", "file": "", "size": 0, "sha256": "", "image": ""}
    ]
    if with_run:
        lines.append(
            {
                **base, "seq": 2, "purpose": "run", "file": "export.tsv", "size": len(REAL),
                "sha256": hashlib.sha256(REAL).hexdigest(), "image": IMAGE, "approval": 1,
            }
        )  # fmt: skip
    rechain(path, [json.dumps({**line, "prev": ""}).encode() for line in lines])
    return path.read_bytes()


def approval_shape() -> str:
    from test_binding import PREVIEW, cells

    from agent_airlock import shape

    return shape.shape_hash(cells(PREVIEW))


def test_an_old_ledger_verifies_and_keeps_its_bytes(path: Path, clock: Clock) -> None:
    data = old_ledger(path)
    entries = ledger.verify(path)
    assert [(e.purpose, e.vault, e.start) for e in entries] == [("approval", "", 0), ("run", "", 0)]
    assert binding.find_open_run(path) is None
    approve(path, clock)  # the same binding, now with a label
    assert path.read_bytes().startswith(data)
    assert record(path, clock, approval=3).decision == "approved"
    assert path.read_bytes().startswith(data)


def test_an_old_approval_starts_no_run(path: Path, clock: Clock) -> None:
    data = old_ledger(path, with_run=False)
    with pytest.raises(LedgerError, match=r"^approval_without_vault$"):
        start(path, clock)
    assert path.read_bytes() == data


def test_an_old_run_passes_no_export(path: Path) -> None:
    old_ledger(path)
    with pytest.raises(BindingError, match=r"^no_start$"):
        check(path)


def test_the_old_rules_still_hold_for_old_lines(path: Path) -> None:
    old_ledger(path)
    changed(path, 1, decision="refused")
    with pytest.raises(LedgerError, match=r"^line 2: run_decision$"):
        ledger.verify(path)


# The lock, with real processes -------------------------------------------------------------------

SRC = str(Path(ledger.__file__).parents[1])
TESTS = str(Path(__file__).parent)
# Waits for the go file, so that the writers overlap, then makes one call and says how it ended.
WRITER = """
import sys, time
from datetime import timedelta
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
import test_binding as t
from agent_airlock import binding, ledger
path, go, job, number = Path(sys.argv[3]), Path(sys.argv[4]), sys.argv[5], int(sys.argv[6])
now = t.T0 + timedelta(seconds=100)
while not go.exists():
    time.sleep(0.01)
try:
    if job == "start":
        binding.start_run(path, t.config(), commit=t.COMMIT, image=t.IMAGE, vault=t.VAULT,
                          approval=1, by="runner", now=now)
    else:
        for n in range(15):
            ledger.append(path, direction="in", purpose="code", file=f"f{number}-{n}.txt",
                          size=1, sha256="ab" * 32, commit=t.COMMIT, image="",
                          decision="approved", by="tester", now=now)
    print("ok")
except ledger.LedgerError as err:
    print(err)
"""


def writers(path: Path, job: str, count: int = 4) -> list[str]:
    go = path.with_name("go")
    command = [sys.executable, "-I", "-c", WRITER, TESTS, SRC, str(path), str(go), job]
    running = [
        subprocess.Popen([*command, str(n)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for n in range(count)
    ]
    go.write_bytes(b"")
    said = []
    for process in running:
        out, err = process.communicate(timeout=60)
        assert process.returncode == 0, err.decode(errors="replace")
        said.append(out.decode().strip())
    go.unlink()
    return said


def test_writers_in_processes_keep_the_chain(path: Path) -> None:
    assert writers(path, "append") == ["ok"] * 4
    assert len(ledger.verify(path)) == 60


def test_processes_that_start_at_once_use_the_approval_once(path: Path, clock: Clock) -> None:
    approve(path, clock)
    said = sorted(writers(path, "start"))
    assert said == ["ok", "run_open", "run_open", "run_open"]
    assert [e.purpose for e in ledger.verify(path)] == ["approval", "run_started"]


HOLDER = """
import os, sys
from datetime import timedelta
from pathlib import Path
sys.path[:0] = sys.argv[1:3]
import test_binding as t
from agent_airlock import binding, ledger
path, job = Path(sys.argv[3]), sys.argv[4]
if job == "crash":
    binding.start_run(path, t.config(), commit=t.COMMIT, image=t.IMAGE, vault=t.VAULT,
                      approval=1, by="runner", now=t.T0 + timedelta(seconds=100))
    os._exit(7)  # the kit dies before the run has an end
with ledger._writer_lock(path):
    print("held", flush=True)
    sys.stdin.readline()
"""


def holder(path: Path, job: str) -> subprocess.Popen[bytes]:
    command = [sys.executable, "-I", "-c", HOLDER, TESTS, SRC, str(path), job]
    return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def test_a_crash_between_start_and_end_leaves_an_open_run(path: Path, clock: Clock) -> None:
    approve(path, clock)
    process = holder(path, "crash")
    process.communicate(timeout=60)
    assert process.returncode == 7
    begun = binding.find_open_run(path)
    assert begun is not None and begun.approval == 1
    later = T0 + timedelta(seconds=200)
    with pytest.raises(LedgerError, match=r"^run_open$"):
        start(path, lambda: later)
    binding.end_run(path, start=begun.seq, outcome="closed_by_person", by="tester", now=later)
    with pytest.raises(LedgerError, match=r"^approval_used$"):
        start(path, lambda: later)


def test_no_line_is_written_while_another_writer_holds_the_lock(
    path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    approve(path, clock)
    before = path.read_bytes()
    monkeypatch.setattr(ledger, "LOCK_SECONDS", 0.2)
    process = holder(path, "hold")
    try:
        assert process.stdout is not None
        assert process.stdout.readline().strip() == b"held"
        for call in (lambda: start(path, clock), lambda: approve(path, clock, vault="other")):
            with pytest.raises(LedgerError, match=r"^locked$"):
                call()
        assert path.read_bytes() == before
    finally:
        process.kill()  # a killed writer leaves no lock behind
        process.communicate(timeout=60)
    assert start(path, clock).seq == 2


def test_no_line_is_written_without_a_lock(path: Path, clock: Clock) -> None:
    path.with_name("ledger.jsonl.lock").mkdir()
    with pytest.raises(LedgerError, match=r"^lock_unavailable$"):
        approve(path, clock)
    assert not path.exists()


def test_neither_lock_call_there_means_no_writing(
    path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ledger, "_lock_module", lambda _name: None)
    with pytest.raises(LedgerError, match=r"^lock_unavailable$"):
        approve(path, clock)
    assert not path.exists()


# What may stand in the lock file's place ------------------------------------------------------

LOCK = "ledger.jsonl.lock"


def fake_lstat(monkeypatch: pytest.MonkeyPatch, answer: os.stat_result | None) -> None:
    """`lstat` of the lock file answers `answer`; None: there is none. So the path changes between
    the check and the opening, or looks like a link where none can be made."""
    real = os.lstat

    def lstat(path: Any, *args: Any, **kw: Any) -> os.stat_result:
        if Path(path).name != LOCK:
            return real(path, *args, **kw)
        if answer is None:
            raise FileNotFoundError
        return answer

    monkeypatch.setattr(os, "lstat", lstat)


def refused_for_its_lock(path: Path, clock: Clock) -> None:
    with pytest.raises(LedgerError, match=r"^lock_unavailable$"):
        approve(path, clock)
    assert not path.exists()


def test_a_lock_path_that_lstat_calls_a_link_is_not_opened(
    path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    link = os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, 0, 0, 0, 0, 0, 0))
    fake_lstat(monkeypatch, link)
    refused_for_its_lock(path, clock)
    assert not path.with_name(LOCK).exists()


def test_a_lock_file_swapped_before_it_is_opened_is_refused(
    path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = path.with_name("other")
    other.write_bytes(b"")
    path.with_name(LOCK).write_bytes(b"")
    fake_lstat(monkeypatch, os.stat(other))
    refused_for_its_lock(path, clock)


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="needs links and O_NOFOLLOW")
@pytest.mark.parametrize("seen", [True, False], ids=["there before", "put there after the check"])
def test_a_link_as_lock_file_is_not_followed(
    path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch, seen: bool
) -> None:
    target = path.with_name("target")
    path.with_name(LOCK).symlink_to(target)
    if not seen:
        fake_lstat(monkeypatch, None)
    refused_for_its_lock(path, clock)
    assert not target.exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
@pytest.mark.parametrize("seen", [True, False], ids=["there before", "put there after the check"])
def test_a_pipe_as_lock_file_is_refused(
    path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch, seen: bool
) -> None:
    os.mkfifo(path.with_name(LOCK))
    if not seen:
        fake_lstat(monkeypatch, None)
    refused_for_its_lock(path, clock)
