"""The tamper-evident ledger (docs/formats.md, section 6)."""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent_airlock.files import ReadError, read_limited

ZERO_HASH = "0" * 64
MAX_SIZE = 2**53
# A ledger above this size is not read.
MAX_LEDGER_BYTES = 64 * 1024 * 1024

_HEX64 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_IMAGE = re.compile(r"sha256:[0-9a-f]{64}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_BY = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")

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
    return None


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
        raise LedgerError(f"line {last}: no_final_newline")
    entries: list[Entry] = []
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
        if not isinstance(obj, dict) or set(obj) != _FIELDS:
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
        entries.append(Entry(**obj))
        prev = hashlib.sha256(line).hexdigest()
    return tuple(entries), prev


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
) -> Entry:
    """Verify the ledger, validate the fields and append one line.

    Raises LedgerError and nothing else, whatever the argument values.
    """
    if not isinstance(path, Path):
        raise LedgerError("bad_path")
    if now is not None and not isinstance(now, datetime):
        raise LedgerError("bad_time")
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
    obj: dict[str, Any] = {
        "seq": len(entries) + 1,
        "time": stamp,
        "direction": direction,
        "purpose": purpose,
        "file": file,
        "size": size,
        "sha256": sha256,
        "commit": commit,
        "image": image,
        "decision": decision,
        "by": by,
        "prev": prev,
    }
    code = _validate(obj)
    if code is not None:
        raise LedgerError(code)
    if entries and stamp < entries[-1].time:
        raise LedgerError("time_order")
    line = _serialise(obj)
    if len(data) + len(line) > MAX_LEDGER_BYTES:
        raise LedgerError("too_large")  # the result could no longer be read
    try:
        with path.open("ab") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
    except (OSError, ValueError):
        raise LedgerError("unwritable") from None
    return Entry(**obj)


__all__ = [
    "Entry",
    "LedgerError",
    "append",
    "file_sha256",
    "head",
    "verify",
]
