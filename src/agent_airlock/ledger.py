"""The tamper-evident ledger (docs/formats.md, section 6)."""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import json
import os
import re
import stat
import time
from collections.abc import Iterator, Sequence, Set
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent_airlock.files import ReadError, read_limited

ZERO_HASH = "0" * 64
MAX_SIZE = 2**53
# A ledger above this size is not read.
MAX_LEDGER_BYTES = 64 * 1024 * 1024
# How long `append` waits for another writer before it refuses.
LOCK_SECONDS = 10.0

_HEX64 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_BY = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
# The label of a vault: what an approval is valid for.
VAULT_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,31}")

DIRECTIONS = ("in", "out", "internal")
PURPOSES = (
    "code",
    "request",
    "shape",
    "image",
    "export",
    "masked_log",
    "form",
    "selftest",
    "approval",
    "run_started",
    "run",
    "run_end",
    "preview",
    "settings",
)
DECISIONS = ("approved", "refused")
_FIELDS = frozenset(
    {
        "seq",
        "time",
        "direction",
        "purpose",
        "file",
        "size",
        "sha256",
        "commit",
        "image",
        "decision",
        "by",
        "prev",
    }
)
# The five hashes an approval binds and a run records (section 9), each 64 lower-case hex digits.
BINDING_FIELDS = ("shape", "settings", "images", "run", "limits")
_EXTRA_FIELDS: dict[str, frozenset[str]] = {
    "approval": frozenset((*BINDING_FIELDS, "vault")),
    "run_started": frozenset((*BINDING_FIELDS, "approval", "vault")),
    "run": frozenset((*BINDING_FIELDS, "approval", "vault", "start")),
    "run_end": frozenset({"start", "outcome"}),
    # A run on stand-in data whose export passed: what an approval of it must match.
    "preview": frozenset((*BINDING_FIELDS, "standin")),
    # A change of the owner settings: `sha256` is the new file, `previous` the one replaced.
    # `state` says whether it took effect: `begun` does not.
    "settings": frozenset({"previous", "state"}),
}
# Lines written before vault labels and start entries. They are read, never written again.
_OLD_EXTRA_FIELDS: dict[str, frozenset[str]] = {
    "approval": frozenset(BINDING_FIELDS),
    "run": frozenset((*BINDING_FIELDS, "approval")),
}
# How a run that left no record of an export ended. A fixed list: nothing a run wrote gets in.
OUTCOMES = (
    "failed",
    "timed_out",
    "output_refused",
    "could_not_run",
    "export_missing",
    "export_refused",
    "interrupted",
    "closed_by_person",
)
# What a `run` entry must have in common with its start; the shape is the export's own.
_START_FIELDS = ("commit", "image", "approval", "vault", "settings", "images", "run", "limits")
# A change of the owner settings is recorded before it is made (begun) and closed afterwards: done,
# or dropped when the old settings stayed in force.
SETTINGS_STATES = ("begun", "done", "dropped")
# Why a run does not follow from the approval it names, in the order they are tested.
BIND_CODES = (
    "approval_refused",
    "vault_differs",
    "commit_differs",
    "settings_differs",
    "images_differs",
    "run_differs",
    "limits_differs",
    "shape_differs",
    "approval_used",
)


class LedgerError(Exception):
    """The ledger or an entry is refused. The message is a code, never content."""


@dataclass(frozen=True)
class Entry:
    seq: int
    time: str
    direction: str
    purpose: str
    file: str
    size: int
    sha256: str
    commit: str
    image: str
    decision: str
    by: str
    prev: str
    # Only on the entries of approvals and runs that have them; empty or 0 on every other entry.
    shape: str = ""
    settings: str = ""
    images: str = ""
    run: str = ""  # the hash of the run settings, not a run
    limits: str = ""
    approval: int = 0  # start and run: the seq of the approval claimed (an old run: 0 for none)
    previous: str = ""  # settings only: the hash of the owner settings file replaced
    state: str = ""  # settings only: one of SETTINGS_STATES
    vault: str = ""  # approval, start, run; empty on a line written before labels existed
    start: int = 0  # run and end: the seq of the start they end; 0 on an old run
    outcome: str = ""  # end only: one of OUTCOMES
    standin: str = ""  # preview only: the hash of the stand-in data


def _fields_for(purpose: object) -> frozenset[str]:
    """The keys an entry of this purpose has. An unknown purpose gets the base keys."""
    if type(purpose) is str and purpose in _EXTRA_FIELDS:
        return _FIELDS | _EXTRA_FIELDS[purpose]
    return _FIELDS


def _keys_ok(obj: dict[str, Any]) -> bool:
    """The keys of a line as read: the current form of its purpose, or the old one."""
    purpose = obj.get("purpose")
    if set(obj) == _fields_for(purpose):
        return True
    if type(purpose) is str and purpose in _OLD_EXTRA_FIELDS:
        return set(obj) == _FIELDS | _OLD_EXTRA_FIELDS[purpose]
    return False


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_str(value: object) -> bool:
    return type(value) is str


def _validate(obj: dict[str, Any]) -> str | None:
    """Return a code for the first bad field, or None."""
    seq = obj["seq"]
    if not _is_int(seq) or seq < 1:
        return "bad_seq"
    t = obj["time"]
    if not _is_str(t) or _TIME.fullmatch(t) is None:
        return "bad_time"
    try:
        datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return "bad_time"
    if not _is_str(obj["direction"]) or obj["direction"] not in DIRECTIONS:
        return "bad_direction"
    if not _is_str(obj["purpose"]) or obj["purpose"] not in PURPOSES:
        return "bad_purpose"
    file = obj["file"]
    if not _is_str(file) or (file != "" and _FILE.fullmatch(file) is None):
        return "bad_file"
    size = obj["size"]
    if not _is_int(size) or not 0 <= size <= MAX_SIZE:
        return "bad_size"
    digest = obj["sha256"]
    if not _is_str(digest) or (digest != "" and _HEX64.fullmatch(digest) is None):
        return "bad_sha256"
    if (file == "") != (digest == ""):
        return "file_hash_mismatch"
    if obj["purpose"] == "export" and obj["decision"] == "approved" and digest == "":
        return "export_without_hash"  # an approved export must name the bytes approved
    commit = obj["commit"]
    if not _is_str(commit) or (commit != "" and _COMMIT.fullmatch(commit) is None):
        return "bad_commit"
    image = obj["image"]
    if not _is_str(image) or (image != "" and _IMAGE.fullmatch(image) is None):
        return "bad_image"
    if not _is_str(obj["decision"]) or obj["decision"] not in DECISIONS:
        return "bad_decision"
    by = obj["by"]
    if not _is_str(by) or _BY.fullmatch(by) is None:
        return "bad_by"
    prev = obj["prev"]
    if not _is_str(prev) or _HEX64.fullmatch(prev) is None:
        return "bad_prev"
    if obj["purpose"] == "settings":
        return _validate_settings(obj)
    if obj["purpose"] == "run_end":
        return _validate_end(obj)
    if obj["purpose"] in _EXTRA_FIELDS:
        return _validate_binding(obj)
    return None


def _validate_settings(obj: dict[str, Any]) -> str | None:
    """The rules for a change of the owner settings, on top of the base fields."""
    previous = obj["previous"]
    if not _is_str(previous) or _HEX64.fullmatch(previous) is None:
        return "bad_previous"
    if not _is_str(obj["state"]) or obj["state"] not in SETTINGS_STATES:
        return "bad_state"
    if obj["direction"] != "internal":
        return "bad_direction"
    if obj["file"] == "":
        return "bad_file"  # the hash of the new file must be there
    if obj["commit"] != "":
        return "bad_commit"
    if obj["image"] != "":
        return "bad_image"
    if obj["decision"] != "approved":
        return "bad_decision"
    return None


def _validate_binding(obj: dict[str, Any]) -> str | None:
    """The rules for an approval, a start or a run entry, on top of the base fields."""
    for name in BINDING_FIELDS:
        value = obj[name]
        if not _is_str(value) or _HEX64.fullmatch(value) is None:
            return "bad_binding"
    if "vault" in obj:
        vault = obj["vault"]
        if not _is_str(vault) or VAULT_PATTERN.fullmatch(vault) is None:
            return "bad_vault"
    if obj["direction"] != "internal":
        return "bad_direction"
    if obj["commit"] == "":
        return "binding_without_commit"
    purpose = obj["purpose"]
    if purpose != "run" and (obj["file"] != "" or obj["size"] != 0):
        return "bad_file"  # an approval, a start and a preview name no file
    if purpose == "approval":
        # The shape field names what was approved; there is no single image.
        return "bad_image" if obj["image"] != "" else None
    if purpose == "run" and obj["file"] == "":
        return "run_without_export"  # a run names the bytes of the export it produced
    if obj["image"] == "":
        return "run_without_image"
    if purpose == "run_started" and obj["decision"] != "approved":
        return "bad_decision"  # a refused start is not written
    if purpose == "preview":
        standin = obj["standin"]
        if not _is_str(standin) or _HEX64.fullmatch(standin) is None:
            return "bad_standin"
        return None if obj["decision"] == "approved" else "bad_decision"
    approval = obj["approval"]
    lowest = 1 if purpose == "run_started" else 0
    if not _is_int(approval) or not lowest <= approval < obj["seq"]:
        return "bad_approval"
    if "start" in obj and not _is_line_before(obj["start"], obj["seq"]):
        return "bad_start"
    return None


def _is_line_before(value: object, seq: int) -> bool:
    return type(value) is int and 1 <= value < seq


def _validate_end(obj: dict[str, Any]) -> str | None:
    """The rules for the end of a run that left no export, on top of the base fields."""
    if obj["direction"] != "internal":
        return "bad_direction"
    if obj["file"] != "" or obj["size"] != 0:
        return "bad_file"
    if obj["commit"] != "":
        return "bad_commit"
    if obj["image"] != "":
        return "bad_image"
    if obj["decision"] != "refused":
        return "bad_decision"  # nothing is released
    if not _is_line_before(obj["start"], obj["seq"]):
        return "bad_start"
    if not _is_str(obj["outcome"]) or obj["outcome"] not in OUTCOMES:
        return "bad_outcome"
    return None


def bind_code(run: Entry, approval: Entry, used: Set[int]) -> str | None:
    """The first reason, from BIND_CODES, why the start (or old run) `run` does not follow from
    `approval`, or None.

    `used` holds the seq of every approval that is used up: an approval is used once
    (docs/formats.md, section 9).
    """
    if approval.decision != "approved":
        return "approval_refused"
    # The order of BIND_CODES.
    if run.vault != approval.vault:
        return "vault_differs"
    for name in ("commit", "settings", "images", "run", "limits", "shape"):
        if getattr(run, name) != getattr(approval, name):
            return f"{name}_differs"
    if approval.seq in used:
        return "approval_used"
    return None


def _same_binding(a: Entry, b: Entry) -> bool:
    names = ("commit", "vault", *BINDING_FIELDS)
    return all(getattr(a, name) == getattr(b, name) for name in names)


def _previews_of(entries: Sequence[Entry], approval: Entry) -> list[Entry]:
    """The previews of the commit and shape of `approval` under its settings, image list, run
    settings and limits, on any image."""
    names = ("commit", *BINDING_FIELDS)
    return [
        entry
        for entry in entries
        if entry.purpose == "preview"
        and all(getattr(entry, n) == getattr(approval, n) for n in names)
    ]


def find_preview(entries: Sequence[Entry], approval: Entry) -> Entry | None:
    """The latest preview that `approval` can rest on, or None."""
    found = _previews_of(entries, approval)
    return found[-1] if found else None


def _unpreviewed(entry: Entry, entries: Sequence[Entry]) -> str | None:
    """Rules for writing only, so that lines from before previews still verify. An approval needs
    a preview. A start under an approval that had one needs a preview on the image it names; an
    approval from before previews keeps its meaning."""
    if entry.purpose == "approval" and find_preview(entries, entry) is None:
        return "no_preview"
    if entry.purpose == "run_started":
        approval = entries[entry.approval - 1]  # `_order` has checked it
        rests_on = _previews_of(entries[: approval.seq - 1], approval)
        if rests_on and all(p.image != entry.image for p in _previews_of(entries, approval)):
            return "image_not_previewed"
    return None


def open_run(entries: Sequence[Entry]) -> Entry | None:
    """The start that no line has ended, or None. There is at most one: no start is accepted
    while another run is open."""
    for entry in reversed(entries):
        if entry.purpose == "run_started":
            return entry
        if entry.start:  # a later line ended the last start
            return None
    return None


def open_change(entries: Sequence[Entry]) -> Entry | None:
    """The change of the owner settings that was begun and is neither done nor dropped, or None.
    A change begun later takes the place of one left open."""
    last = next((e for e in reversed(entries) if e.purpose == "settings"), None)
    return last if last is not None and last.state == "begun" else None


def _order(entry: Entry, entries: list[Entry] | tuple[Entry, ...], used: Set[int]) -> str | None:
    """The rules between lines: an approval may not repeat one still unused; a start follows from
    an unused approval while no run is open; an end belongs to the open run; a change of the
    owner settings is closed only if it is open."""
    if entry.purpose == "settings":
        if entry.state == "begun":
            return None
        begun = open_change(entries)
        same = ("sha256", "size", "previous")
        if begun is None or any(getattr(begun, n) != getattr(entry, n) for n in same):
            return "no_open_change"
        return None
    if entry.purpose == "approval":
        if entry.decision == "approved" and any(
            e.purpose == "approval"
            and e.decision == "approved"
            and e.seq not in used
            and _same_binding(e, entry)
            for e in entries
        ):
            # A second approval of the same binding while one is unused: typically a retry after
            # a write that was reported as failed but had reached the file.
            return "duplicate_approval"
        return None
    if entry.purpose == "run_started":
        if open_run(entries) is not None:
            return "run_open"
        claimed = entries[entry.approval - 1]  # 1 <= approval < seq, checked by _validate
        if claimed.purpose != "approval":
            return "bad_approval_ref"
        if claimed.vault == "":
            return "approval_without_vault"
        return bind_code(entry, claimed, used)
    if entry.start:  # a run or an end of the current form
        return _end_order(entry, open_run(entries))
    if entry.purpose == "run":
        return _old_run_order(entry, entries, used)
    return None


def _end_order(entry: Entry, begun: Entry | None) -> str | None:
    if begun is None or begun.seq != entry.start:
        return "no_open_run"
    if entry.purpose == "run_end":
        return None
    if any(getattr(entry, n) != getattr(begun, n) for n in _START_FIELDS):
        return "start_differs"
    # The decision follows from the ledger, never from the writer: approved exactly when the
    # export has the shape the start was approved with.
    if entry.shape == begun.shape:
        return None if entry.decision == "approved" else "run_decision"
    return "shape_differs" if entry.decision == "approved" else None


def _old_run_order(
    entry: Entry, entries: list[Entry] | tuple[Entry, ...], used: Set[int]
) -> str | None:
    """The rule a run line without a start was written under; such lines are only read."""
    code: str | None = "no_approval"
    if entry.approval != 0:
        claimed = entries[entry.approval - 1]  # 1 <= approval < seq, checked by _validate
        if claimed.purpose != "approval":
            return "bad_approval_ref"
        code = bind_code(entry, claimed, used)
    if entry.decision == "approved":
        return code  # None when bound; otherwise why the run does not follow
    if code is None:
        return "run_decision"  # bound, yet recorded as refused
    return None


def _uses_approval(entry: Entry) -> bool:
    """Every start uses up its approval; an old run without a start only if it was approved."""
    if entry.purpose == "run_started":
        return True
    return entry.purpose == "run" and not entry.start and entry.decision == "approved"


def _used(entries: list[Entry] | tuple[Entry, ...]) -> set[int]:
    return {e.approval for e in entries if _uses_approval(e)}


def _serialise(obj: dict[str, Any]) -> bytes:
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    return text.encode("ascii")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_key")
        result[key] = value
    return result


def _read(path: Path) -> bytes:
    try:
        return read_limited(path, MAX_LEDGER_BYTES)
    except ReadError as err:
        if str(err) == "absent":
            return b""
        raise LedgerError(str(err)) from None


def _verify_bytes(data: bytes) -> tuple[tuple[Entry, ...], str]:
    """Verify the bytes of a ledger; return the entries and the hash of the last line."""
    if data == b"":
        return (), ZERO_HASH
    if not data.endswith(b"\n"):
        last = data.count(b"\n") + 1
        # An interrupted write leaves a last line without its line feed.
        raise LedgerError(f"line {last}: torn_last_line")
    entries: list[Entry] = []
    used: set[int] = set()  # approvals used up so far
    prev = ZERO_HASH
    last_time = ""
    start = 0
    number = 0
    # One line at a time: a file of nothing but line feeds must not become a huge list first.
    while start < len(data):
        end = data.index(b"\n", start) + 1  # found: the data ends with a line feed
        line = data[start:end]
        start = end
        number += 1
        if not line.isascii():
            raise LedgerError(f"line {number}: not_ascii")
        try:
            obj = json.loads(line.decode("ascii"), object_pairs_hook=_no_duplicates)
        except (ValueError, RecursionError):
            raise LedgerError(f"line {number}: bad_json") from None
        if not isinstance(obj, dict) or not _keys_ok(obj):
            raise LedgerError(f"line {number}: bad_keys")
        code = _validate(obj)
        if code is not None:
            raise LedgerError(f"line {number}: {code}")
        if _serialise(obj) != line:
            raise LedgerError(f"line {number}: not_canonical")
        if obj["seq"] != number:
            raise LedgerError(f"line {number}: bad_seq")
        if obj["prev"] != prev:
            raise LedgerError(f"line {number}: bad_prev")
        # The format makes text order time order.
        if obj["time"] < last_time:
            raise LedgerError(f"line {number}: time_order")
        last_time = obj["time"]
        entry = Entry(**obj)
        code = _order(entry, entries, used)
        if code is not None:
            raise LedgerError(f"line {number}: {code}")
        if _uses_approval(entry):
            used.add(entry.approval)
        entries.append(entry)
        prev = hashlib.sha256(line).hexdigest()
    return tuple(entries), prev


def verify_with_head(path: Path) -> tuple[tuple[Entry, ...], str]:
    """Verify the ledger from one read; return its entries and its head. Raises LedgerError."""
    return _verify_bytes(_read(path))


def verify(path: Path) -> tuple[Entry, ...]:
    """Verify the whole ledger. A missing file is an empty ledger. Raises LedgerError."""
    return _verify_bytes(_read(path))[0]


def head(path: Path) -> str:
    """SHA-256 of the last line; 64 zeros if the ledger is empty or absent.

    The ledger is verified first: the head of a broken ledger is not given out.
    """
    return _verify_bytes(_read(path))[1]


def file_sha256(path: Path) -> tuple[int, str]:
    """Size and SHA-256 (lower-case hex) of a file."""
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(1 << 20):
                digest.update(chunk)
                size += len(chunk)
    except OSError:
        raise LedgerError("unreadable") from None
    return size, digest.hexdigest()


def _lock_module(name: str) -> Any:
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


def _try_lock(fd: int) -> bool:
    """Lock the open lock file without waiting; False if another writer holds it.

    Chosen by the module there is, not by `sys.platform`: `flock` where it exists, else the
    Windows byte lock. Neither: the ledger is not written.
    """
    fcntl, msvcrt = _lock_module("fcntl"), _lock_module("msvcrt")
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif msvcrt is not None:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            raise LedgerError("lock_unavailable")
    except (BlockingIOError, PermissionError):
        return False
    except OSError:
        raise LedgerError("lock_unavailable") from None
    return True


def _open_lock(path: Path) -> int:
    """Open the lock file, creating it if missing; only a regular file that is not a link.

    Checked with `lstat` before, as `files` does, because not every system has `O_NOFOLLOW`, and
    again on the open file. Without blocking, so that a pipe there cannot make the kit wait.
    """
    flags = os.O_RDWR | os.O_CREAT
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        lock = path.with_name(path.name + ".lock")
        try:
            before = os.lstat(lock)
        except FileNotFoundError:
            before = None
        if before is not None and not stat.S_ISREG(before.st_mode):
            raise LedgerError("lock_unavailable")
        fd = os.open(lock, flags, 0o600)
    except (OSError, ValueError):
        raise LedgerError("lock_unavailable") from None
    try:
        after = os.fstat(fd)
    except OSError:
        os.close(fd)
        raise LedgerError("lock_unavailable") from None
    swapped = before is not None and (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
    if not stat.S_ISREG(after.st_mode) or swapped:
        os.close(fd)
        raise LedgerError("lock_unavailable")
    return fd


@contextlib.contextmanager
def _writer_lock(path: Path) -> Iterator[None]:
    """Hold the ledger's writer lock, on a file of its own beside it. Fails closed: without the
    lock nothing is written. The system drops it when the process ends."""
    fd = _open_lock(path)
    try:
        deadline = time.monotonic() + LOCK_SECONDS
        while not _try_lock(fd):
            if time.monotonic() >= deadline:
                raise LedgerError("locked")
            time.sleep(0.02)
        yield
    finally:
        os.close(fd)  # also releases the lock


def append(
    path: Path,
    *,
    direction: str,
    purpose: str,
    file: str,
    size: int,
    sha256: str,
    commit: str,
    image: str,
    decision: str,
    by: str,
    now: datetime | None = None,
    shape: str | None = None,
    settings: str | None = None,
    images: str | None = None,
    run: str | None = None,
    limits: str | None = None,
    approval: int | None = None,
    previous: str | None = None,
    state: str | None = None,
    vault: str | None = None,
    start: int | None = None,
    outcome: str | None = None,
    standin: str | None = None,
) -> Entry:
    """Verify the ledger, validate the fields and append one line, one writer at a time.

    Every argument that defaults to None is given exactly for the purposes that have the field
    (docs/formats.md, section 6), and left out otherwise.
    Raises LedgerError and nothing else, whatever the argument values.
    """
    if not isinstance(path, Path):
        raise LedgerError("bad_path")
    if now is not None and not isinstance(now, datetime):
        raise LedgerError("bad_time")
    fields: dict[str, Any] = {
        "direction": direction,
        "purpose": purpose,
        "file": file,
        "size": size,
        "sha256": sha256,
        "commit": commit,
        "image": image,
        "decision": decision,
        "by": by,
    }
    extra: dict[str, object] = {
        "shape": shape,
        "settings": settings,
        "images": images,
        "run": run,
        "limits": limits,
        "approval": approval,
        "previous": previous,
        "state": state,
        "vault": vault,
        "start": start,
        "outcome": outcome,
        "standin": standin,
    }
    fields.update({key: value for key, value in extra.items() if value is not None})
    with _writer_lock(path):
        return _append_locked(path, fields, now)


def _append_locked(path: Path, fields: dict[str, Any], now: datetime | None) -> Entry:
    data = _read(path)
    entries, prev = _verify_bytes(data)
    if now is None:
        now = datetime.now(UTC)
    try:
        if now.tzinfo is None or now.utcoffset() is None:
            raise LedgerError("bad_time")
        stamp = now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except LedgerError:
        raise
    except Exception:  # an odd tzinfo or a date out of range: refuse, never crash
        raise LedgerError("bad_time") from None
    obj: dict[str, Any] = {"seq": len(entries) + 1, "time": stamp, "prev": prev, **fields}
    if set(obj) != _fields_for(obj["purpose"]):
        raise LedgerError("bad_keys")
    code = _validate(obj)
    if code is not None:
        raise LedgerError(code)
    if entries and stamp < entries[-1].time:
        raise LedgerError("time_order")
    code = _order(Entry(**obj), entries, _used(entries))
    code = code or _unpreviewed(Entry(**obj), entries)
    if code is not None:
        raise LedgerError(code)
    line = _serialise(obj)
    if len(data) + len(line) > MAX_LEDGER_BYTES:
        raise LedgerError("would_exceed_limit")  # the result could no longer be read
    try:
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
    except (OSError, ValueError):
        raise LedgerError("unwritable") from None
    try:
        try:
            written = os.write(fd, line)  # the whole line in one call
        except OSError:
            raise LedgerError("unwritable") from None
        if written != len(line):
            raise LedgerError("torn_write")  # part of the line reached the file
        try:
            os.fsync(fd)
        except OSError:
            # The line was written; whether it is on disk is not known. Not "unwritable": a retry
            # would add a second approval (refused as duplicate_approval).
            raise LedgerError("written_not_synced") from None
    finally:
        os.close(fd)
    return Entry(**obj)


__all__ = [
    "BINDING_FIELDS",
    "BIND_CODES",
    "LOCK_SECONDS",
    "OUTCOMES",
    "VAULT_PATTERN",
    "Entry",
    "LedgerError",
    "append",
    "bind_code",
    "file_sha256",
    "find_preview",
    "head",
    "open_change",
    "open_run",
    "verify",
    "verify_with_head",
]
