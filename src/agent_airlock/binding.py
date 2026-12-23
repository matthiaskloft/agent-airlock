"""The approval binding (docs/formats.md, section 9).

An approval is a ledger entry that binds a person's "yes" to six things: the commit, the shape
of the export, the disclosure settings, the list of approved images, the run settings (the whole
`[run]` section: entry command, steps and limits) and `[limits]`; and to one vault label. A run
is two ledger entries: a start, written before anything runs, which claims one approval and uses
it up, and an end (the export, or why there is none). An export passes `check` only if it is the
export of a run whose start followed from the approval, and the configuration is still the
approved one.
"""

from __future__ import annotations

import dataclasses
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from agent_airlock import export, ledger, shape
from agent_airlock.config import Config, RunSettings, settings_hash
from agent_airlock.export import Cell

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# A text value of the run settings: printable ASCII, so that a line feed can end it.
_TEXT = re.compile(r"[\x20-\x7e]{1,4096}")
# The hashes a person confirms with the binding hash, in this order.
_CONFIRMED = ("shape", "settings", "images", "run", "limits")

# Refusals of `check`, in the order they are tested. Ledger refusals come first, with their own
# codes (section 6).
CODES = (
    "export_refused",  # record_run only: the export does not pass the rules
    "image_not_approved",  # the image is not in the configuration (start_run, check)
    "no_open_run",  # record_run only
    "not_recorded",
    "no_start",  # a run recorded before starts existed
    *ledger.BIND_CODES,
)


class BindingError(Exception):
    """An export or a run does not follow from an approval. The message is one of CODES."""


def images_bytes(digests: Sequence[str]) -> bytes:
    """Canonical form of the list of approved images: `images`, then the digests sorted, one per
    line, each line ending in a line feed. Raises ValueError for a digest that is not allowed."""
    if len(set(digests)) != len(digests):
        raise ValueError("duplicate image")
    for digest in digests:
        if type(digest) is not str or _DIGEST.fullmatch(digest) is None:
            raise ValueError("image is not a digest")
    return b"".join(line.encode("ascii") + b"\n" for line in ("images", *sorted(digests)))


def _text(value: object) -> str:
    if type(value) is not str or _TEXT.fullmatch(value) is None:
        raise ValueError("run setting is not allowed text")
    return value


def run_bytes(run: RunSettings) -> bytes:
    """Canonical form of the run settings: every field of `RunSettings`, taken from the dataclass
    itself so that a field added later is bound without a change here.

    The line `run`, then one block per field in order of the field names: for a text value
    `<name> <text>`; for an integer `<name> <decimal>`; for a list of texts `<name> <count>` and
    then each text on its own line. Every line ends in a line feed. Texts are 1 to 4096 characters
    of printable ASCII. Any other value, or a field of another type, raises ValueError: a setting
    that cannot be bound is refused, never left out.

    The form can be read back exactly only because each field's type is fixed: `parse_config`
    gives every field one type (a list for `entry`, `steps` and `code`, an integer or a text for the
    others), so a count line and a text line of the same name cannot both occur. The form is of
    the values as written: `cpus = "2"` and `cpus = "2.0"`, or `memory = "2g"` and
    `memory = "2048m"`, mean the same limit but hash differently. That can only give a false
    `run_differs`, never a false match.
    """
    lines = ["run"]
    for field in sorted(dataclasses.fields(run), key=lambda f: f.name):
        value = getattr(run, field.name)
        if type(value) is int:
            lines.append(f"{field.name} {value}")
        elif type(value) is str:
            lines.append(f"{field.name} {_text(value)}")
        elif type(value) is tuple:
            lines.append(f"{field.name} {len(value)}")
            lines.extend(_text(item) for item in value)
        else:
            raise ValueError("run setting has a type that cannot be bound")
    return b"".join(line.encode("ascii") + b"\n" for line in lines)


def limits_bytes(runs_per_day: int) -> bytes:
    """Canonical form of `[limits]`: the line `limits`, then `runs_per_day <decimal>`, each line
    ending in a line feed. Raises ValueError for a value that is not a non-negative integer."""
    if type(runs_per_day) is not int or runs_per_day < 0:
        raise ValueError("runs_per_day is not allowed")
    return f"limits\nruns_per_day {runs_per_day}\n".encode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Binding:
    """What an approval binds and a run records. Every hash is 64 lower-case hex digits."""

    commit: str
    shape: str
    settings: str
    images: str
    run: str
    limits: str


def binding_bytes(bound: Binding) -> bytes:
    """Canonical form of what a person confirms: the line `binding`, then `shape <hash>`,
    `settings <hash>`, `images <hash>`, `run <hash>`, `limits <hash>`, each line ending in a line
    feed. The commit
    is not part of it: the person types it."""
    lines = ("binding", *(f"{name} {getattr(bound, name)}" for name in _CONFIRMED))
    return b"".join(line.encode("ascii") + b"\n" for line in lines)


def binding_hash(bound: Binding) -> str:
    """SHA-256 of `binding_bytes`: the one hash `shape` shows and `approve` requires."""
    return _sha256(binding_bytes(bound))


def binding_of(config: Config, shape_hash: str, commit: str) -> Binding:
    """The binding of a configuration, a shape and a commit."""
    return Binding(
        commit=commit,
        shape=shape_hash,
        settings=settings_hash(config.export),
        images=_sha256(images_bytes(config.image_digests)),
        run=_sha256(run_bytes(config.run)),
        limits=_sha256(limits_bytes(config.runs_per_day)),
    )


def approve(
    path: Path,
    config: Config,
    approved: Sequence[Cell],
    *,
    commit: str,
    vault: str,
    by: str,
    now: datetime | None = None,
) -> ledger.Entry:
    """Append an approval of the shape `approved` under `config` for `commit` and the vault
    labelled `vault`.

    Raises LedgerError (the ledger refuses or cannot be read or written) or ValueError (a cell, the
    images or the run settings cannot be put in canonical form).
    """
    bound = binding_of(config, shape.shape_hash(approved), commit)
    return ledger.append(
        path,
        direction="internal",
        purpose="approval",
        file="",
        size=0,
        sha256="",
        commit=bound.commit,
        image="",
        decision="approved",
        by=by,
        now=now,
        shape=bound.shape,
        settings=bound.settings,
        images=bound.images,
        run=bound.run,
        limits=bound.limits,
        vault=vault,
    )


def record_preview(
    path: Path,
    config: Config,
    *,
    commit: str,
    image: str,
    shape_hash: str,
    standin: str,
    by: str,
    now: datetime | None = None,
) -> ledger.Entry:
    """Append a preview: `commit` ran in `image` on stand-in data with the hash `standin` and
    its export, of the shape `shape_hash`, passed the gate. Only `airlock preview` (and the
    self-test, on its own ledger) calls this; `approve` needs such an entry.

    Raises BindingError (`image_not_approved`), LedgerError or ValueError."""
    if image not in config.image_digests:
        raise BindingError("image_not_approved")
    bound = binding_of(config, shape_hash, commit)
    return ledger.append(
        path,
        direction="internal",
        purpose="preview",
        file="",
        size=0,
        sha256="",
        commit=commit,
        image=image,
        decision="approved",
        by=by,
        now=now,
        shape=bound.shape,
        settings=bound.settings,
        images=bound.images,
        run=bound.run,
        limits=bound.limits,
        standin=standin,
    )


def previewed(
    entries: Sequence[ledger.Entry], config: Config, shape_hash: str, commit: str
) -> ledger.Entry | None:
    """The preview that an approval of this commit and shape under `config` would follow."""
    bound = binding_of(config, shape_hash, commit)
    wanted = ledger.Entry(
        0, "", "", "approval", "", 0, "", commit, "", "", "", "",
        shape=bound.shape, settings=bound.settings, images=bound.images, run=bound.run,
        limits=bound.limits,
    )  # fmt: skip
    return ledger.find_preview(entries, wanted)


def start_run(
    path: Path,
    config: Config,
    *,
    commit: str,
    image: str,
    vault: str,
    approval: int,
    by: str,
    now: datetime | None = None,
) -> ledger.Entry:
    """Append the start of a run on the real data, before anything of it runs. It uses up the
    approval. **Start the container only if this returns.**

    `config` is the configuration the run is started with. The ledger refuses the entry unless it
    follows from the approval and no run is open. Raises BindingError (`image_not_approved`),
    LedgerError or ValueError; a refusal uses nothing up (LedgerError `written_not_synced` is not
    one: the entry is most likely written).
    """
    if image not in config.image_digests:
        raise BindingError("image_not_approved")
    entries = ledger.verify(path)
    if type(approval) is not int or not 0 < approval <= len(entries):
        raise ledger.LedgerError("bad_approval")
    claimed = entries[approval - 1]
    if claimed.purpose != "approval":
        raise ledger.LedgerError("bad_approval_ref")
    bound = binding_of(config, claimed.shape, commit)
    return ledger.append(
        path,
        direction="internal",
        purpose="run_started",
        file="",
        size=0,
        sha256="",
        commit=commit,
        image=image,
        decision="approved",
        by=by,
        now=now,
        shape=bound.shape,
        settings=bound.settings,
        images=bound.images,
        run=bound.run,
        limits=bound.limits,
        approval=approval,
        vault=vault,
    )


def record_run(
    path: Path,
    config: Config,
    data: bytes,
    *,
    file: str,
    start: int,
    by: str,
    now: datetime | None = None,
) -> ledger.Entry:
    """Append the export of the open run that began with line `start`; this ends the run.

    Everything but the export comes from the start. The decision is `approved` exactly when the
    export has the approved shape; it is computed here and checked again by the ledger. Raises
    BindingError (`no_open_run`, `settings_differs`, `export_refused`), LedgerError or ValueError;
    the run is then still open, and `end_run` ends it.
    """
    begun = find_open_run(path)
    if begun is None or begun.seq != start:
        raise BindingError("no_open_run")
    if settings_hash(config.export) != begun.settings:
        raise BindingError("settings_differs")  # the export is read by these rules
    cells, findings = export.parse_export(data, config.export)
    if findings:
        raise BindingError("export_refused")
    shape_hash = shape.shape_hash(cells)
    return ledger.append(
        path,
        direction="internal",
        purpose="run",
        file=file,
        size=len(data),
        sha256=_sha256(data),
        commit=begun.commit,
        image=begun.image,
        decision="approved" if shape_hash == begun.shape else "refused",
        by=by,
        now=now,
        shape=shape_hash,
        settings=begun.settings,
        images=begun.images,
        run=begun.run,
        limits=begun.limits,
        approval=begun.approval,
        vault=begun.vault,
        start=begun.seq,
    )


def end_run(
    path: Path, *, start: int, outcome: str, by: str, now: datetime | None = None
) -> ledger.Entry:
    """End the open run that began with line `start` without an export. `outcome` is one of
    `ledger.OUTCOMES`; a person closing a run left open gives `closed_by_person`. The approval
    stays used. Raises LedgerError."""
    return ledger.append(
        path,
        direction="internal",
        purpose="run_end",
        file="",
        size=0,
        sha256="",
        commit="",
        image="",
        decision="refused",
        by=by,
        now=now,
        start=start,
        outcome=outcome,
    )


def find_open_run(path: Path) -> ledger.Entry | None:
    """The start that nothing has ended, or None; while there is one, no other run starts.
    Raises LedgerError."""
    return ledger.open_run(ledger.verify(path))


def check(
    entries: Sequence[ledger.Entry], config: Config, data: bytes, cells: Sequence[Cell]
) -> ledger.Entry:
    """Return the approval that the export `data` (parsed into `cells`) follows from.

    `entries` come from a ledger that verified. Raises BindingError with a code from CODES.
    """
    digest = _sha256(data)
    runs = [e for e in entries if e.purpose == "run" and e.sha256 == digest]
    if not runs:
        raise BindingError("not_recorded")
    run = runs[-1]  # the latest run that produced these bytes
    if not run.start:
        raise BindingError("no_start")
    # That the run matches its start, and the start its approval, is verified with the ledger.
    if run.decision != "approved":
        raise BindingError("shape_differs")
    approval = entries[run.approval - 1]
    # The configuration now must still be the approved one: the rules just applied come from it.
    now = binding_of(config, shape.shape_hash(cells), run.commit)
    for name in ("settings", "images", "run", "limits", "shape"):
        if getattr(now, name) != getattr(approval, name):
            raise BindingError(f"{name}_differs")
    # The list hash can match while the run names another image: the ledger holds only the hash
    # of the list, so membership is checked here again, against the list in force now.
    if run.image not in config.image_digests:
        raise BindingError("image_not_approved")
    return approval


__all__ = [
    "CODES",
    "Binding",
    "BindingError",
    "approve",
    "binding_bytes",
    "binding_hash",
    "binding_of",
    "check",
    "end_run",
    "find_open_run",
    "images_bytes",
    "limits_bytes",
    "previewed",
    "record_preview",
    "record_run",
    "run_bytes",
    "start_run",
]
