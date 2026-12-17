"""The request file written by the agent (docs/formats.md, section 5). Untrusted input."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

MAX_BYTES = 1024

_COMMIT = re.compile(r"[0-9a-f]{40}")
_RUN = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")


class RequestError(Exception):
    """The request is refused. The message is a fixed code, never content of the file."""


@dataclass(frozen=True)
class Request:
    commit: str
    run: str


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RequestError("duplicate_key")
        result[key] = value
    return result


def parse_request(data: bytes) -> Request:
    """Parse and validate a request. Raises RequestError with a fixed code."""
    if not isinstance(data, bytes):
        raise RequestError("not_bytes")
    if len(data) == 0:
        raise RequestError("empty")
    if len(data) > MAX_BYTES:
        raise RequestError("too_long")
    if not data.isascii():
        raise RequestError("not_ascii")
    text = data.decode("ascii")
    try:
        obj = json.loads(text, object_pairs_hook=_no_duplicates)
    except RequestError:
        raise
    except (ValueError, RecursionError):
        raise RequestError("bad_json") from None
    if not isinstance(obj, dict):
        raise RequestError("not_object")
    if set(obj) != {"commit", "run"}:
        raise RequestError("bad_keys")
    commit = obj["commit"]
    run = obj["run"]
    if type(commit) is not str or type(run) is not str:
        raise RequestError("bad_type")
    if _COMMIT.fullmatch(commit) is None:
        raise RequestError("bad_commit")
    if _RUN.fullmatch(run) is None:
        raise RequestError("bad_run")
    # Only the canonical bytes are accepted: no other whitespace, this key order, no escapes.
    if data != canonical_bytes(commit, run):
        raise RequestError("not_canonical")
    return Request(commit=commit, run=run)


def canonical_bytes(commit: str, run: str) -> bytes:
    """The one accepted form of a request with these (already valid) values."""
    return b'{"commit":"' + commit.encode("ascii") + b'","run":"' + run.encode("ascii") + b'"}\n'
