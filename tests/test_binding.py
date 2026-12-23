"""The approval binding: canonical forms, ledger rules, tampering and every refusal of check."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import random
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from settingsfiles import effective

from agent_airlock import binding, ledger, shape
from agent_airlock.binding import BindingError
from agent_airlock.config import Config, RunSettings, settings_hash, settings_text
from agent_airlock.export import Cell, parse_export
from agent_airlock.ledger import LedgerError

pytestmark = pytest.mark.usefixtures("approvals_without_preview")

IMAGE = "sha256:" + "5e" * 32
OTHER_IMAGE = "sha256:" + "0a" * 32
COMMIT = "0123456789abcdef0123456789abcdef01234567"
OTHER_COMMIT = "89abcdef0123456789abcdef0123456789abcdef"
VAULT = "real"
T0 = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)

CONFIG = """
[project]
name = "example"

[export]
max_lines = 100
estimate_digits = 4
n_base = 10
count_base = 1
count_mask_below = 10

[limits]
runs_per_day = 2

[run]
entry = ["Rscript", "analysis.R"]
steps = ["read", "export"]
code = ["analysis.R", "R"]
memory = "1g"
pids = 64
cpus = "1"
time_limit = 600
output_size = "16m"
output_entries = 1000
log_size = "256k"

[image]
digests = ["sha256:5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e"]
"""

HEADER = b"table\trow\tcolumn\tkind\tvalue\n"
PREVIEW = HEADER + b"tab1\trow_a\tn\tn\t120\ntab1\trow_a\tname\tlabel\tGroup A\n"
REAL = HEADER + b"tab1\trow_a\tn\tn\t3400\ntab1\trow_a\tname\tlabel\tGroup A\n"
OTHER_REAL = REAL.replace(b"3400", b"3410")
OTHER_SHAPE = REAL.replace(b"Group A", b"Group B")


def config(old: str = "", new: str = "") -> Config:
    assert old in CONFIG
    return effective(CONFIG.replace(old, new) if old else CONFIG)


def cells(data: bytes, cfg: Config | None = None) -> tuple[Cell, ...]:
    parsed, findings = parse_export(data, (cfg or config()).export)
    assert findings == ()
    return parsed


class Clock:
    def __init__(self) -> None:
        self.n = 0

    def __call__(self) -> datetime:
        self.n += 1
        return T0 + timedelta(seconds=self.n)


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "ledger.jsonl"


@pytest.fixture
def clock() -> Clock:
    return Clock()


def approve(path: Path, clock: Clock, cfg: Config | None = None, **kw: Any) -> ledger.Entry:
    fields: dict[str, Any] = {"commit": COMMIT, "vault": VAULT, "by": "tester", **kw}
    return binding.approve(path, cfg or config(), cells(PREVIEW), now=clock(), **fields)


def start(
    path: Path, clock: Callable[[], datetime], cfg: Config | None = None, **kw: Any
) -> ledger.Entry:
    fields: dict[str, Any] = {
        "commit": COMMIT,
        "image": IMAGE,
        "vault": VAULT,
        "approval": 1,
        "by": "runner",
        **kw,
    }
    return binding.start_run(path, cfg or config(), now=clock(), **fields)


def record(
    path: Path, clock: Clock, data: bytes = REAL, cfg: Config | None = None, **kw: Any
) -> ledger.Entry:
    """A whole run: its start, then the record of its export."""
    begun = start(path, clock, cfg, **kw)
    return binding.record_run(
        path,
        cfg or config(),
        data,
        file="export.tsv",
        start=begun.seq,
        by="runner",
        now=clock(),
    )


def check(path: Path, data: bytes = REAL, cfg: Config | None = None) -> ledger.Entry:
    cfg = cfg or config()
    return binding.check(ledger.verify(path), cfg, data, cells(data, cfg))


# Canonical forms ------------------------------------------------------------------------------


def test_images_bytes_is_exact() -> None:
    assert binding.images_bytes([IMAGE, OTHER_IMAGE]) == (
        b"images\n" + OTHER_IMAGE.encode() + b"\n" + IMAGE.encode() + b"\n"
    )
    assert binding.images_bytes([]) == b"images\n"


RUN = RunSettings(
    entry=("Rscript", "analysis.R"),
    steps=("read", "export"),
    code=("analysis.R",),
    memory="1g",
    pids=64,
    cpus="1",
    time_limit=600,
    output_size="16m",
    output_entries=1000,
    log_size="256k",
)
RUN_BYTES = (
    b"run\ncode 1\nanalysis.R\ncpus 1\nentry 2\nRscript\nanalysis.R\nlog_size 256k\nmemory 1g\n"
    b"output_entries 1000\noutput_size 16m\npids 64\nsteps 2\nread\nexport\ntime_limit 600\n"
)
# Every field of the run settings as they are now; a new one must be added here on purpose.
RUN_FIELDS = (
    "code",
    "cpus",
    "entry",
    "log_size",
    "memory",
    "output_entries",
    "output_size",
    "pids",
    "steps",
    "time_limit",
)
RUN_HASH = "4ad91a41019ab14425f8b0ac50b4fe1bf52290c2094b4573156122c7b4c5d2d0"


def test_run_bytes_is_exact() -> None:
    assert binding.run_bytes(RUN) == RUN_BYTES


def test_known_answers() -> None:
    """Pinned hashes: the same on every platform (cross-checked with sha256sum on the bytes)."""

    def sha(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    assert sha(binding.images_bytes([IMAGE, OTHER_IMAGE])) == (
        "ebe7695fdf06f8767c4dee65b88fbcf33531c42788d96ce5775a4279c52f1666"
    )
    assert sha(binding.images_bytes([])) == (
        "4d896c5fe3ccf5510c18a53ae23da967722c66d0a843d0359a7e3ee440952bc6"
    )
    assert sha(RUN_BYTES) == RUN_HASH


def test_images_order_does_not_matter_property() -> None:
    rng = random.Random(20301)
    for _ in range(200):
        digests = sorted({"sha256:" + rng.randbytes(32).hex() for _ in range(rng.randint(0, 8))})
        shuffled = digests[:]
        rng.shuffle(shuffled)
        assert binding.images_bytes(shuffled) == binding.images_bytes(digests)


_INT_FIELDS = ("pids", "time_limit", "output_entries")


def _read_run(data: bytes) -> dict[str, object]:
    """Read the run form back, knowing only which fields are lists: it is unambiguous."""
    lines = data.decode("ascii").split("\n")
    assert lines[0] == "run" and lines[-1] == ""
    lines = lines[1:-1]
    out: dict[str, object] = {}
    while lines:
        name, _, value = lines.pop(0).partition(" ")
        if name in ("entry", "steps", "code"):
            out[name] = tuple(lines.pop(0) for _ in range(int(value)))
        else:
            out[name] = int(value) if name in _INT_FIELDS else value
    return out


def test_run_form_is_injective_property() -> None:
    """Different run settings never give the same bytes: the form reads back exactly."""
    rng = random.Random(20302)
    alphabet = [chr(c) for c in range(0x20, 0x7F)]

    def text() -> str:
        return "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 4)))

    seen: dict[bytes, RunSettings] = {}
    for _ in range(2000):
        run = RunSettings(
            entry=tuple(text() for _ in range(rng.randint(1, 3))),
            steps=tuple(text() for _ in range(rng.randint(0, 3))),
            code=tuple(text() for _ in range(rng.randint(1, 3))),
            memory=text(),
            pids=rng.randint(0, 10**6),
            cpus=text(),
            time_limit=rng.randint(0, 10**6),
            output_size=text(),
            output_entries=rng.randint(0, 10**6),
            log_size=text(),
        )
        data = binding.run_bytes(run)
        assert _read_run(data) == dataclasses.asdict(run)
        assert seen.setdefault(data, run) == run


@pytest.mark.parametrize(
    "changes",
    [
        {"entry": ("a\nb",)},
        {"entry": ("",)},
        {"entry": ("\u00e4",)},
        {"entry": ("x" * 4097,)},
        {"entry": (None,)},
        {"entry": ["list", "not", "tuple"]},
        {"steps": ("a\tb",)},
        {"memory": ""},
        {"memory": 1.5},
        {"pids": True},
        {"pids": None},
    ],
)
def test_run_bytes_refuses(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        binding.run_bytes(dataclasses.replace(RUN, **changes))


def _changed(value: Any) -> Any:
    """Another valid value of the same type."""
    if type(value) is int:
        return value + 1
    if type(value) is str:
        return value + "x"
    if type(value) is tuple:
        return (*value, "x")
    raise AssertionError("a field type the coverage test does not know: extend it")


def test_every_export_rule_is_bound() -> None:
    """settings_text lists its fields by hand: a field added to ExportRules must be added there."""
    rules = config().export
    text = settings_text(rules)
    for field in dataclasses.fields(rules):
        assert f" {field.name}=" in text or text.startswith(f"settings: {field.name}=")
        other = dataclasses.replace(rules, **{field.name: _changed(getattr(rules, field.name))})
        assert settings_hash(other) != settings_hash(rules), field.name


def test_the_run_settings_are_the_known_ones() -> None:
    """The binding is generic over RunSettings; this pins the fields it covers today."""
    assert tuple(sorted(f.name for f in dataclasses.fields(RunSettings))) == RUN_FIELDS
    data = binding.run_bytes(config().run)
    names = [line.split(" ")[0] for line in data.decode("ascii").split("\n") if " " in line]
    assert tuple(names) == RUN_FIELDS


def test_every_run_setting_is_bound() -> None:
    """run_bytes takes its fields from the dataclass: each one is in the form and in the hash."""
    run = config().run
    data = binding.run_bytes(run)
    for field in dataclasses.fields(run):
        assert re.search(rb"^" + field.name.encode() + rb" ", data, re.MULTILINE), field.name
        other = dataclasses.replace(run, **{field.name: _changed(getattr(run, field.name))})
        assert binding.run_bytes(other) != data, field.name


@pytest.mark.parametrize(
    "digests",
    [[IMAGE, IMAGE], ["sha256:" + "5E" * 32], [IMAGE + "\n"], ["image:latest"], [3]],
)
def test_images_bytes_refuses(digests: list[Any]) -> None:
    with pytest.raises(ValueError):
        binding.images_bytes(digests)


def test_the_four_forms_cannot_be_taken_for_each_other() -> None:
    starts = {
        shape.shape_bytes(cells(PREVIEW))[:6],
        b"settin",  # settings_text starts with "settings: "
        binding.images_bytes([])[:6],
        binding.run_bytes(RUN)[:6],
    }
    assert len(starts) == 4


def test_binding_of_uses_the_configuration() -> None:
    cfg = config()
    bound = binding.binding_of(cfg, "ab" * 32, COMMIT)
    assert bound.images == hashlib.sha256(binding.images_bytes(cfg.image_digests)).hexdigest()
    assert bound.run == hashlib.sha256(binding.run_bytes(cfg.run)).hexdigest()
    other = config("estimate_digits = 4", "estimate_digits = 5")
    assert binding.binding_of(other, "ab" * 32, COMMIT).settings != bound.settings


# Approve, record, check: the accepting path ---------------------------------------------------


def test_approve_record_check(path: Path, clock: Clock) -> None:
    approval = approve(path, clock)
    assert approval.purpose == "approval" and approval.decision == "approved"
    assert approval.shape == shape.shape_hash(cells(PREVIEW)) and approval.vault == VAULT
    assert approval.file == "" and approval.image == "" and approval.direction == "internal"
    run = record(path, clock)
    assert run.decision == "approved" and run.approval == 1 and run.start == 2
    assert run.sha256 == hashlib.sha256(REAL).hexdigest() and run.size == len(REAL)
    assert run.image == IMAGE and run.vault == VAULT
    assert check(path) == approval
    assert [e.purpose for e in ledger.verify(path)] == ["approval", "run_started", "run"]


def test_the_start_holds_what_was_approved_and_what_runs(path: Path, clock: Clock) -> None:
    approval = approve(path, clock)
    begun = start(path, clock)
    assert (begun.approval, begun.commit, begun.image, begun.vault) == (1, COMMIT, IMAGE, VAULT)
    for name in ledger.BINDING_FIELDS:
        assert getattr(begun, name) == getattr(approval, name)
    assert (begun.file, begun.size, begun.sha256, begun.decision) == ("", 0, "", "approved")


def test_ledger_line_of_an_approval_is_canonical(path: Path, clock: Clock) -> None:
    approve(path, clock)
    obj = json.loads(path.read_bytes())
    assert set(obj) == {
        *("seq", "time", "direction", "purpose", "file", "size", "sha256", "commit", "image"),
        *("decision", "by", "prev", "shape", "settings", "images", "run", "limits", "vault"),
    }


def test_an_approval_waits_for_its_run(path: Path, clock: Clock) -> None:
    approve(path, clock)
    ledger.append(
        path,
        direction="in",
        purpose="code",
        file="a.txt",
        size=1,
        sha256="ab" * 32,
        commit=COMMIT,
        image="",
        decision="approved",
        by="tester",
        now=clock(),
    )
    assert record(path, clock).decision == "approved"


# Every refusal of check -----------------------------------------------------------------------


def test_not_recorded(path: Path, clock: Clock) -> None:
    approve(path, clock)
    with pytest.raises(BindingError, match=r"^not_recorded$"):
        check(path)
    record(path, clock)
    with pytest.raises(BindingError, match=r"^not_recorded$"):
        check(path, OTHER_REAL)


# Every refusal of a start ----------------------------------------------------------------------


def refused_start(path: Path, clock: Clock, code: str, **kw: Any) -> None:
    """The start is refused with `code` and writes nothing, so it uses nothing up."""
    before = path.read_bytes()
    with pytest.raises((LedgerError, BindingError), match=rf"^{code}$"):
        start(path, clock, **kw)
    assert path.read_bytes() == before


def test_approval_refused(path: Path, clock: Clock) -> None:
    bound = binding.binding_of(config(), shape.shape_hash(cells(PREVIEW)), COMMIT)
    ledger.append(
        path,
        direction="internal",
        purpose="approval",
        file="",
        size=0,
        sha256="",
        commit=COMMIT,
        image="",
        decision="refused",
        by="tester",
        now=clock(),
        shape=bound.shape,
        settings=bound.settings,
        images=bound.images,
        run=bound.run,
        limits=bound.limits,
        vault=VAULT,
    )
    refused_start(path, clock, "approval_refused")


@pytest.mark.parametrize(
    ("kw", "code"),
    [
        ({"vault": "rehearsal"}, "vault_differs"),
        ({"vault": "Real"}, "bad_vault"),
        ({"vault": ""}, "bad_vault"),
        ({"commit": OTHER_COMMIT}, "commit_differs"),
        ({"image": OTHER_IMAGE}, "image_not_approved"),
        ({"approval": 0}, "bad_approval"),
        ({"approval": 2}, "bad_approval"),
        ({"approval": -1}, "bad_approval"),
    ],
)
def test_a_refused_start_writes_nothing(
    path: Path, clock: Clock, kw: dict[str, Any], code: str
) -> None:
    approve(path, clock)
    refused_start(path, clock, code, **kw)
    assert record(path, clock).decision == "approved"  # the approval is still unused


@pytest.mark.parametrize(
    ("old", "new", "code"),
    [
        ("count_mask_below = 10", "count_mask_below = 20", "settings_differs"),
        ('digests = ["', f'digests = ["{OTHER_IMAGE}", "', "images_differs"),
        ('"analysis.R"', '"other.R"', "run_differs"),
        ("runs_per_day = 2", "runs_per_day = 3", "limits_differs"),
    ],
)
def test_no_start_under_another_configuration(
    path: Path, clock: Clock, old: str, new: str, code: str
) -> None:
    approve(path, clock)
    refused_start(path, clock, code, cfg=config(old, new))


@pytest.mark.parametrize(
    ("old", "new", "code"),
    [
        ("count_mask_below = 10", "count_mask_below = 20", "settings_differs"),
        ('digests = ["', f'digests = ["{OTHER_IMAGE}", "', "images_differs"),
        ('"analysis.R"', '"other.R"', "run_differs"),
        ("runs_per_day = 2", "runs_per_day = 3", "limits_differs"),
    ],
)
def test_configuration_changed_after_the_run(
    path: Path, clock: Clock, old: str, new: str, code: str
) -> None:
    approve(path, clock)
    assert record(path, clock).decision == "approved"
    with pytest.raises(BindingError, match=rf"^{code}$"):
        check(path, cfg=config(old, new))


def test_shape_differs(path: Path, clock: Clock) -> None:
    approve(path, clock)
    assert record(path, clock, data=OTHER_SHAPE).decision == "refused"
    with pytest.raises(BindingError, match=r"^shape_differs$"):
        check(path, OTHER_SHAPE)
    refused_start(path, clock, "approval_used")  # the refused run used it up all the same


def test_approval_used(path: Path, clock: Clock) -> None:
    """Single use: a second start on the same approval is refused."""
    approve(path, clock)
    assert record(path, clock).decision == "approved"
    refused_start(path, clock, "approval_used")
    check(path)  # the first run's export still passes


def test_a_new_approval_allows_a_new_run(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    approve(path, clock)
    assert record(path, clock, data=OTHER_REAL, approval=4).decision == "approved"
    assert check(path, OTHER_REAL).seq == 4


def test_record_run_refuses_an_export_that_breaks_a_rule(path: Path, clock: Clock) -> None:
    approve(path, clock)
    with pytest.raises(BindingError, match=r"^export_refused$"):
        record(path, clock, data=REAL.replace(b"3400", b"7"))
    entries = ledger.verify(path)
    assert len(entries) == 2 and ledger.open_run(entries) == entries[1]  # still to be ended


def test_record_run_needs_the_open_run_and_its_settings(path: Path, clock: Clock) -> None:
    approve(path, clock)
    begun = start(path, clock)
    other = config("count_mask_below = 10", "count_mask_below = 20")
    for cfg, seq, code in (
        (config(), 1, "no_open_run"),
        (config(), 3, "no_open_run"),
        (other, begun.seq, "settings_differs"),
    ):
        with pytest.raises(BindingError, match=rf"^{code}$"):
            binding.record_run(path, cfg, REAL, file="export.tsv", start=seq, by="runner")
    assert len(ledger.verify(path)) == 2


def test_a_claim_of_a_line_that_is_no_approval(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    refused_start(path, clock, "bad_approval_ref", approval=2)


def test_codes_are_listed() -> None:
    assert set(ledger.BIND_CODES) <= set(binding.CODES)
    assert len(set(binding.CODES)) == len(binding.CODES)


# Ledger rules for the new entries -------------------------------------------------------------


def _fields(clock: Clock, **changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "direction": "internal",
        "purpose": "approval",
        "file": "",
        "size": 0,
        "sha256": "",
        "commit": COMMIT,
        "image": "",
        "decision": "approved",
        "by": "tester",
        "now": clock(),
        "shape": "11" * 32,
        "settings": "22" * 32,
        "images": "33" * 32,
        "run": "44" * 32,
        "limits": "66" * 32,
        "vault": VAULT,
    }
    fields.update(changes)
    return {k: v for k, v in fields.items() if v is not ...}


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"shape": "AB" * 32}, "bad_binding"),
        ({"settings": ""}, "bad_binding"),
        ({"images": 5}, "bad_binding"),
        ({"run": "4" * 63}, "bad_binding"),
        ({"limits": ""}, "bad_binding"),
        ({"vault": "1vault"}, "bad_vault"),
        ({"vault": "a_b"}, "bad_vault"),
        ({"vault": "a" * 33}, "bad_vault"),
        ({"direction": "in"}, "bad_direction"),
        ({"commit": ""}, "binding_without_commit"),
        ({"file": "a.tsv", "sha256": "ab" * 32}, "bad_file"),
        ({"size": 1}, "bad_file"),
        ({"image": IMAGE}, "bad_image"),
        ({"shape": ...}, "bad_keys"),
        ({"vault": ...}, "bad_keys"),  # the old form is read, never written
        ({"approval": 0}, "bad_keys"),
        ({"purpose": "code"}, "bad_keys"),  # binding fields on another purpose
    ],
)
def test_approval_entry_rules(path: Path, clock: Clock, changes: dict[str, Any], code: str) -> None:
    with pytest.raises(LedgerError, match=rf"^{code}$"):
        ledger.append(path, **_fields(clock, **changes))
    assert not path.exists()


def _start_fields(clock: Clock, **changes: Any) -> dict[str, Any]:
    base = {"purpose": "run_started", "image": IMAGE, "approval": 1}
    return _fields(clock, **{**base, **changes})


def _run_fields(clock: Clock, **changes: Any) -> dict[str, Any]:
    base = {
        "purpose": "run",
        "file": "export.tsv",
        "size": 10,
        "sha256": "ab" * 32,
        "image": IMAGE,
        "approval": 1,
        "start": 2,
    }
    return _fields(clock, **{**base, **changes})


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"file": "a.tsv", "sha256": "ab" * 32}, "bad_file"),
        ({"image": ""}, "run_without_image"),
        ({"decision": "refused"}, "bad_decision"),
        ({"approval": 0}, "bad_approval"),
        ({"approval": 2}, "bad_approval"),
        ({"approval": True}, "bad_approval"),
        ({"approval": "1"}, "bad_approval"),
        ({"approval": ...}, "bad_keys"),
        ({"start": 1}, "bad_keys"),
        ({"vault": "other"}, "vault_differs"),
        ({"commit": OTHER_COMMIT}, "commit_differs"),
        ({"shape": "55" * 32}, "shape_differs"),
        ({"settings": "55" * 32}, "settings_differs"),
        ({"images": "55" * 32}, "images_differs"),
        ({"run": "55" * 32}, "run_differs"),
        ({"limits": "55" * 32}, "limits_differs"),
    ],
)
def test_start_entry_rules(path: Path, clock: Clock, changes: dict[str, Any], code: str) -> None:
    ledger.append(path, **_fields(clock))
    with pytest.raises(LedgerError, match=rf"^{code}$"):
        ledger.append(path, **_start_fields(clock, **changes))
    assert len(ledger.verify(path)) == 1


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"file": "", "sha256": "", "size": 0}, "run_without_export"),
        ({"image": ""}, "run_without_image"),
        ({"start": 0}, "bad_start"),
        ({"start": 3}, "bad_start"),
        ({"start": True}, "bad_start"),
        ({"start": ...}, "bad_keys"),  # a run without a start cannot be written any more
        ({"start": 1}, "no_open_run"),
        ({"commit": OTHER_COMMIT}, "start_differs"),
        ({"image": OTHER_IMAGE}, "start_differs"),
        ({"approval": 0}, "start_differs"),
        ({"vault": "other"}, "start_differs"),
        ({"settings": "55" * 32}, "start_differs"),
        ({"images": "55" * 32}, "start_differs"),
        ({"run": "55" * 32}, "start_differs"),
        ({"limits": "55" * 32}, "start_differs"),
        ({"shape": "55" * 32}, "shape_differs"),
        ({"decision": "refused"}, "run_decision"),
    ],
)
def test_run_entry_rules(path: Path, clock: Clock, changes: dict[str, Any], code: str) -> None:
    ledger.append(path, **_fields(clock))
    ledger.append(path, **_start_fields(clock))
    with pytest.raises(LedgerError, match=rf"^{code}$"):
        ledger.append(path, **_run_fields(clock, **changes))
    assert len(ledger.verify(path)) == 2


# Tampering ------------------------------------------------------------------------------------


def rechain(path: Path, lines: list[bytes]) -> None:
    """Write `lines` with every prev recomputed: what a writer who rewrites the chain can do."""
    out: list[bytes] = []
    prev = "0" * 64
    for line in lines:
        obj = json.loads(line)
        obj["prev"] = prev
        text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        out.append(text.encode("ascii"))
        prev = hashlib.sha256(out[-1]).hexdigest()
    path.write_bytes(b"".join(out))


def lines_of(path: Path) -> list[bytes]:
    return path.read_bytes().split(b"\n")[:-1]


def changed(path: Path, index: int, **values: Any) -> None:
    """Change one line and recompute the chain."""
    lines = lines_of(path)
    obj = json.loads(lines[index])
    obj.update(values)
    lines[index] = json.dumps(obj).encode()
    rechain(path, lines)


def test_edited_approval_breaks_the_chain(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    other = config("count_mask_below = 10", "count_mask_below = 20").export
    new = settings_hash(other).encode()
    old = settings_hash(config().export).encode()
    path.write_bytes(path.read_bytes().replace(old, new, 1))
    with pytest.raises(LedgerError, match=r"^line 2: bad_prev$"):
        ledger.verify(path)


@pytest.mark.parametrize(
    ("values", "code"),
    [({"settings": "55" * 32}, "settings_differs"), ({"vault": "rehearsal"}, "vault_differs")],
)
def test_edited_approval_with_a_rewritten_chain_is_refused(
    path: Path, clock: Clock, values: dict[str, Any], code: str
) -> None:
    approve(path, clock)
    record(path, clock)
    changed(path, 0, **values)
    with pytest.raises(LedgerError, match=rf"^line 2: {code}$"):
        ledger.verify(path)


def test_swapped_approval_from_other_settings_is_refused(path: Path, clock: Clock) -> None:
    """A run made under settings B claims, by a rewritten line, the approval for settings A."""
    approve(path, clock)  # seq 1: settings A
    other = config("count_mask_below = 10", "count_mask_below = 20")
    approve(path, clock, cfg=other)  # seq 2: settings B
    assert record(path, clock, cfg=other, approval=2).decision == "approved"
    changed(path, 2, approval=1)
    with pytest.raises(LedgerError, match=r"^line 3: settings_differs$"):
        ledger.verify(path)


def test_replayed_approval_line_is_refused(path: Path, clock: Clock) -> None:
    """The approval line copied to the end, to be claimed by a second run."""
    approve(path, clock)
    record(path, clock)
    lines = lines_of(path)
    path.write_bytes(path.read_bytes() + lines[0] + b"\n")
    with pytest.raises(LedgerError, match=r"^line 4: bad_seq$"):
        ledger.verify(path)


def test_a_bound_run_flipped_to_refused_is_refused(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    changed(path, 2, decision="refused")
    with pytest.raises(LedgerError, match=r"^line 3: run_decision$"):
        ledger.verify(path)


def test_a_start_pointing_at_a_later_line_is_refused(path: Path, clock: Clock) -> None:
    approve(path, clock)
    start(path, clock)
    changed(path, 1, approval=2)
    with pytest.raises(LedgerError, match=r"^line 2: bad_approval$"):
        ledger.verify(path)


def test_binding_fields_on_another_purpose_are_refused(path: Path, clock: Clock) -> None:
    approve(path, clock)
    changed(path, 0, purpose="shape")
    with pytest.raises(LedgerError, match=r"^line 1: bad_keys$"):
        ledger.verify(path)


def test_bind_codes_come_in_the_documented_order(path: Path, clock: Clock) -> None:
    """Vault first, then commit, settings, images, run, limits, shape: a start that differs in
    several says the first."""
    ledger.append(path, **_fields(clock))
    changes: dict[str, Any] = {
        "vault": "other",
        "commit": OTHER_COMMIT,
        "settings": "55" * 32,
        "images": "55" * 32,
        "run": "55" * 32,
        "limits": "55" * 32,
        "shape": "55" * 32,
    }
    seen = []
    for name in list(changes):
        with pytest.raises(LedgerError) as err:
            ledger.append(path, **_start_fields(clock, **changes))
        seen.append(str(err.value))
        del changes[name]
    ledger.append(path, **_start_fields(clock))
    assert seen == list(ledger.BIND_CODES[1:8])


def test_binding_bytes_is_exact_and_leaves_out_the_commit() -> None:
    bound = binding.Binding(
        commit=COMMIT,
        shape="11" * 32,
        settings="22" * 32,
        images="33" * 32,
        run="44" * 32,
        limits="66" * 32,
    )
    expected = "binding\n" + "".join(
        f"{name} {digit * 32}\n"
        for name, digit in (
            ("shape", "11"),
            ("settings", "22"),
            ("images", "33"),
            ("run", "44"),
            ("limits", "66"),
        )
    )
    assert binding.binding_bytes(bound) == expected.encode("ascii")
    assert binding.binding_hash(bound) == hashlib.sha256(expected.encode("ascii")).hexdigest()
    other = binding.Binding(OTHER_COMMIT, *(getattr(bound, n) for n in binding._CONFIRMED))
    assert binding.binding_hash(other) == binding.binding_hash(bound)
    for name in binding._CONFIRMED:
        changed = binding.Binding(**{**bound.__dict__, name: "55" * 32})
        assert binding.binding_hash(changed) != binding.binding_hash(bound)


def test_check_refuses_a_run_whose_image_is_not_in_the_list(path: Path, clock: Clock) -> None:
    """The ledger keeps only the hash of the image list, so a rewritten start and run can name an
    image outside the list and still verify; check tests membership itself."""
    approve(path, clock)
    record(path, clock)
    changed(path, 1, image=OTHER_IMAGE)
    changed(path, 2, image=OTHER_IMAGE)
    assert ledger.verify(path)[2].image == OTHER_IMAGE
    with pytest.raises(BindingError, match=r"^image_not_approved$"):
        check(path)


# Review findings, second round ------------------------------------------------------------------


def test_check_compares_the_export_itself_with_the_approval(path: Path, clock: Clock) -> None:
    """A run entry may claim the approved shape for bytes of another shape (a writer other than
    record_run): check computes the shape of the export itself, not only the recorded one."""
    a = approve(path, clock)
    start(path, clock)
    ledger.append(
        path,
        direction="internal",
        purpose="run",
        file="export.tsv",
        size=len(OTHER_SHAPE),
        sha256=hashlib.sha256(OTHER_SHAPE).hexdigest(),
        commit=COMMIT,
        image=IMAGE,
        decision="approved",
        by="runner",
        now=clock(),
        shape=a.shape,
        settings=a.settings,
        images=a.images,
        run=a.run,
        limits=a.limits,
        approval=1,
        vault=VAULT,
        start=2,
    )
    with pytest.raises(BindingError, match=r"^shape_differs$"):
        check(path, OTHER_SHAPE)


def test_limits_are_bound_and_project_and_hosts_are_not() -> None:
    """[limits] is inside the binding; [project] and [hosts.windows] are outside it (formats.md
    section 9 says why)."""

    def digest(cfg: Config) -> str:
        return binding.binding_hash(binding.binding_of(cfg, "11" * 32, COMMIT))

    base = digest(config())
    assert digest(config("runs_per_day = 2", "runs_per_day = 3")) != base
    assert digest(config('name = "example"', 'name = "other"')) == base
    hosts = (
        '\n[hosts.windows]\nagent_distribution = "dist-a"\nrunner_distribution = "dist-b"\n'
        'agent_user = "user_a"\nrunner_user = "user_b"\n'
    )
    assert digest(effective(CONFIG + hosts)) == base


def test_limits_bytes_is_exact() -> None:
    assert binding.limits_bytes(2) == b"limits\nruns_per_day 2\n"
    for bad in (-1, True, "2"):
        with pytest.raises(ValueError):
            binding.limits_bytes(bad)  # type: ignore[arg-type]


def test_a_second_unused_approval_of_the_same_binding_is_refused(path: Path, clock: Clock) -> None:
    """A retry after a failed write must not leave two unused approvals for one binding."""
    approve(path, clock)
    with pytest.raises(LedgerError, match=r"^duplicate_approval$"):
        approve(path, clock)
    approve(path, clock, commit=OTHER_COMMIT)  # another binding may be approved
    approve(path, clock, vault="rehearsal")  # and the same for another vault
    record(path, clock)  # once the first is used, the same binding may be approved again
    approve(path, clock)
    purposes = [e.purpose for e in ledger.verify(path)]
    assert purposes == ["approval"] * 3 + ["run_started", "run", "approval"]
