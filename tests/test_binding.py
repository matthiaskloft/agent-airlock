"""The approval binding: canonical forms, ledger rules, tampering and every refusal of check."""

from __future__ import annotations

import hashlib
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_airlock import binding, ledger, shape
from agent_airlock.binding import BindingError
from agent_airlock.config import Config, parse_config, settings_hash
from agent_airlock.export import Cell, parse_export
from agent_airlock.ledger import LedgerError

IMAGE = "sha256:" + "5e" * 32
OTHER_IMAGE = "sha256:" + "0a" * 32
COMMIT = "0123456789abcdef0123456789abcdef01234567"
OTHER_COMMIT = "89abcdef0123456789abcdef0123456789abcdef"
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

[run]
entry = ["Rscript", "analysis.R"]
steps = ["read", "export"]
memory = "1g"
pids = 64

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
    return parse_config(CONFIG.replace(old, new) if old else CONFIG)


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
    fields: dict[str, Any] = {"commit": COMMIT, "by": "tester", **kw}
    return binding.approve(path, cfg or config(), cells(PREVIEW), now=clock(), **fields)


def record(
    path: Path, clock: Clock, data: bytes = REAL, cfg: Config | None = None, **kw: Any
) -> ledger.Entry:
    fields: dict[str, Any] = {
        "file": "export.tsv",
        "commit": COMMIT,
        "image": IMAGE,
        "approval": 1,
        "by": "runner",
        **kw,
    }
    return binding.record_run(path, cfg or config(), data, now=clock(), **fields)


def check(path: Path, data: bytes = REAL, cfg: Config | None = None) -> ledger.Entry:
    cfg = cfg or config()
    return binding.check(ledger.verify(path), cfg, data, cells(data, cfg))


# Canonical forms ------------------------------------------------------------------------------


def test_images_bytes_is_exact() -> None:
    assert binding.images_bytes([IMAGE, OTHER_IMAGE]) == (
        b"images\n" + OTHER_IMAGE.encode() + b"\n" + IMAGE.encode() + b"\n"
    )
    assert binding.images_bytes([]) == b"images\n"


def test_entry_bytes_is_exact() -> None:
    assert binding.entry_bytes(["Rscript", "analysis.R"]) == b"entry\nRscript\nanalysis.R\n"
    assert binding.entry_bytes(["a b", "--x=1"]) == b"entry\na b\n--x=1\n"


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
    assert sha(binding.entry_bytes(["Rscript", "analysis.R"])) == (
        "85744a5095cba28d2f713043f870813a505aa5533e4fd25855992f004f601498"
    )


def test_images_order_does_not_matter_property() -> None:
    rng = random.Random(20301)
    for _ in range(200):
        digests = sorted({"sha256:" + rng.randbytes(32).hex() for _ in range(rng.randint(0, 8))})
        shuffled = digests[:]
        rng.shuffle(shuffled)
        assert binding.images_bytes(shuffled) == binding.images_bytes(digests)


def test_entry_form_is_injective_property() -> None:
    """Different commands never give the same bytes: the form can be read back exactly."""
    rng = random.Random(20302)
    alphabet = [chr(c) for c in range(0x20, 0x7F)]
    seen: dict[bytes, tuple[str, ...]] = {}
    for _ in range(2000):
        entry = tuple(
            "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 4)))
            for _ in range(rng.randint(1, 3))
        )
        data = binding.entry_bytes(entry)
        assert tuple(data.decode("ascii").split("\n")[1:-1]) == entry
        assert seen.setdefault(data, entry) == entry


@pytest.mark.parametrize(
    "digests",
    [[IMAGE, IMAGE], ["sha256:" + "5E" * 32], [IMAGE + "\n"], ["image:latest"], [3]],
)
def test_images_bytes_refuses(digests: list[Any]) -> None:
    with pytest.raises(ValueError):
        binding.images_bytes(digests)


@pytest.mark.parametrize("entry", [[], [""], ["a\nb"], ["a\tb"], ["\u00e4"], [None], ["x" * 4097]])
def test_entry_bytes_refuses(entry: list[Any]) -> None:
    with pytest.raises(ValueError):
        binding.entry_bytes(entry)


def test_the_four_forms_cannot_be_taken_for_each_other() -> None:
    starts = {
        shape.shape_bytes(cells(PREVIEW))[:6],
        b"settin",  # settings_text starts with "settings: "
        binding.images_bytes([])[:6],
        binding.entry_bytes(["x"])[:6],
    }
    assert len(starts) == 4


def test_binding_of_uses_the_configuration() -> None:
    cfg = config()
    bound = binding.binding_of(cfg, "ab" * 32, COMMIT)
    assert bound.images == hashlib.sha256(binding.images_bytes(cfg.image_digests)).hexdigest()
    assert bound.entry == hashlib.sha256(b"entry\nRscript\nanalysis.R\n").hexdigest()
    other = config("estimate_digits = 4", "estimate_digits = 5")
    assert binding.binding_of(other, "ab" * 32, COMMIT).settings != bound.settings


# Approve, record, check: the accepting path ---------------------------------------------------


def test_approve_record_check(path: Path, clock: Clock) -> None:
    approval = approve(path, clock)
    assert approval.purpose == "approval" and approval.decision == "approved"
    assert approval.shape == shape.shape_hash(cells(PREVIEW))
    assert approval.file == "" and approval.image == "" and approval.direction == "internal"
    run = record(path, clock)
    assert run.decision == "approved" and run.approval == 1
    assert run.sha256 == hashlib.sha256(REAL).hexdigest() and run.size == len(REAL)
    assert run.image == IMAGE
    assert check(path) == approval
    assert [e.purpose for e in ledger.verify(path)] == ["approval", "run"]


def test_ledger_line_of_an_approval_is_canonical(path: Path, clock: Clock) -> None:
    approve(path, clock)
    obj = json.loads(path.read_bytes())
    assert set(obj) == {
        *("seq", "time", "direction", "purpose", "file", "size", "sha256", "commit", "image"),
        *("decision", "by", "prev", "shape", "settings", "images", "entry"),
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


def test_no_approval(path: Path, clock: Clock) -> None:
    assert record(path, clock, approval=0).decision == "refused"
    with pytest.raises(BindingError, match=r"^no_approval$"):
        check(path)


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
        entry=bound.entry,
    )
    assert record(path, clock).decision == "refused"
    with pytest.raises(BindingError, match=r"^approval_refused$"):
        check(path)


def test_commit_differs(path: Path, clock: Clock) -> None:
    approve(path, clock)
    assert record(path, clock, commit=OTHER_COMMIT).decision == "refused"
    with pytest.raises(BindingError, match=r"^commit_differs$"):
        check(path)


@pytest.mark.parametrize(
    ("old", "new", "code"),
    [
        ("count_mask_below = 10", "count_mask_below = 20", "settings_differs"),
        ('digests = ["', f'digests = ["{OTHER_IMAGE}", "', "images_differs"),
        ('"analysis.R"', '"other.R"', "entry_differs"),
    ],
)
def test_run_under_another_configuration(
    path: Path, clock: Clock, old: str, new: str, code: str
) -> None:
    """The run ran under another configuration than the one approved."""
    approve(path, clock)
    ran = config(old, new)
    assert record(path, clock, cfg=ran).decision == "refused"
    for cfg in (ran, config()):  # whatever the configuration at the check
        with pytest.raises(BindingError, match=rf"^{code}$"):
            check(path, cfg=cfg)


@pytest.mark.parametrize(
    ("old", "new", "code"),
    [
        ("count_mask_below = 10", "count_mask_below = 20", "settings_differs"),
        ('digests = ["', f'digests = ["{OTHER_IMAGE}", "', "images_differs"),
        ('"analysis.R"', '"other.R"', "entry_differs"),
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


def test_approval_used(path: Path, clock: Clock) -> None:
    """Single use: a second run on the same approval does not follow from it."""
    approve(path, clock)
    assert record(path, clock).decision == "approved"
    assert record(path, clock, data=OTHER_REAL).decision == "refused"
    with pytest.raises(BindingError, match=r"^approval_used$"):
        check(path, OTHER_REAL)
    check(path)  # the first run's export still passes


def test_a_new_approval_allows_a_new_run(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    approve(path, clock)
    assert record(path, clock, data=OTHER_REAL, approval=3).decision == "approved"
    assert check(path, OTHER_REAL).seq == 3


def test_a_refused_run_does_not_use_the_approval(path: Path, clock: Clock) -> None:
    approve(path, clock)
    assert record(path, clock, commit=OTHER_COMMIT).decision == "refused"
    assert record(path, clock).decision == "approved"
    check(path)


def test_latest_run_of_the_same_bytes_counts(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    record(path, clock)  # the same bytes again: a replayed run, refused
    with pytest.raises(BindingError, match=r"^approval_used$"):
        check(path)


def test_record_run_refuses_an_export_that_breaks_a_rule(path: Path, clock: Clock) -> None:
    approve(path, clock)
    with pytest.raises(BindingError, match=r"^export_refused$"):
        record(path, clock, data=REAL.replace(b"3400", b"7"))
    assert len(ledger.verify(path)) == 1


def test_record_run_refuses_an_image_not_in_the_configuration(path: Path, clock: Clock) -> None:
    approve(path, clock)
    with pytest.raises(BindingError, match=r"^image_not_approved$"):
        record(path, clock, image=OTHER_IMAGE)
    assert len(ledger.verify(path)) == 1


@pytest.mark.parametrize(("approval", "code"), [(2, "bad_approval"), (-1, "bad_approval")])
def test_record_run_refuses_a_claim_out_of_range(
    path: Path, clock: Clock, approval: int, code: str
) -> None:
    approve(path, clock)
    with pytest.raises(LedgerError, match=rf"^{code}$"):
        record(path, clock, approval=approval)


def test_record_run_refuses_a_claim_of_a_run(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    with pytest.raises(LedgerError, match=r"^bad_approval_ref$"):
        record(path, clock, approval=2)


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
        "entry": "44" * 32,
    }
    fields.update(changes)
    return {k: v for k, v in fields.items() if v is not ...}


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"shape": "AB" * 32}, "bad_binding"),
        ({"settings": ""}, "bad_binding"),
        ({"images": 5}, "bad_binding"),
        ({"entry": "4" * 63}, "bad_binding"),
        ({"direction": "in"}, "bad_direction"),
        ({"commit": ""}, "binding_without_commit"),
        ({"file": "a.tsv", "sha256": "ab" * 32}, "bad_file"),
        ({"size": 1}, "bad_file"),
        ({"image": IMAGE}, "bad_image"),
        ({"shape": ...}, "bad_keys"),
        ({"approval": 0}, "bad_keys"),
        ({"purpose": "code"}, "bad_keys"),  # binding fields on another purpose
    ],
)
def test_approval_entry_rules(path: Path, clock: Clock, changes: dict[str, Any], code: str) -> None:
    with pytest.raises(LedgerError, match=rf"^{code}$"):
        ledger.append(path, **_fields(clock, **changes))
    assert not path.exists()


def _run_fields(clock: Clock, **changes: Any) -> dict[str, Any]:
    base = {
        "purpose": "run",
        "file": "export.tsv",
        "size": 10,
        "sha256": "ab" * 32,
        "image": IMAGE,
        "approval": 1,
    }
    return _fields(clock, **{**base, **changes})


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"file": "", "sha256": "", "size": 0}, "run_without_export"),
        ({"image": ""}, "run_without_image"),
        ({"approval": 2}, "bad_approval"),
        ({"approval": -1}, "bad_approval"),
        ({"approval": True}, "bad_approval"),
        ({"approval": "1"}, "bad_approval"),
        ({"approval": ...}, "bad_keys"),
        ({"approval": 0}, "no_approval"),
        ({"commit": OTHER_COMMIT}, "commit_differs"),
        ({"shape": "55" * 32}, "shape_differs"),
        ({"settings": "55" * 32}, "settings_differs"),
        ({"images": "55" * 32}, "images_differs"),
        ({"entry": "55" * 32}, "entry_differs"),
        ({"decision": "refused"}, "run_decision"),
    ],
)
def test_run_entry_rules(path: Path, clock: Clock, changes: dict[str, Any], code: str) -> None:
    ledger.append(path, **_fields(clock))
    with pytest.raises(LedgerError, match=rf"^{code}$"):
        ledger.append(path, **_run_fields(clock, **changes))
    assert len(ledger.verify(path)) == 1


def test_a_refused_run_may_differ(path: Path, clock: Clock) -> None:
    ledger.append(path, **_fields(clock))
    ledger.append(path, **_run_fields(clock, decision="refused", settings="55" * 32))
    ledger.append(path, **_run_fields(clock, decision="refused", approval=0))
    assert [e.decision for e in ledger.verify(path)] == ["approved", "refused", "refused"]


def test_append_refuses_a_second_approved_run(path: Path, clock: Clock) -> None:
    ledger.append(path, **_fields(clock))
    ledger.append(path, **_run_fields(clock))
    with pytest.raises(LedgerError, match=r"^approval_used$"):
        ledger.append(path, **_run_fields(clock))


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


def test_edited_approval_breaks_the_chain(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    other = config("count_mask_below = 10", "count_mask_below = 20").export
    new = settings_hash(other).encode()
    old = settings_hash(config().export).encode()
    path.write_bytes(path.read_bytes().replace(old, new, 1))
    with pytest.raises(LedgerError, match=r"^line 2: bad_prev$"):
        ledger.verify(path)


def test_edited_approval_with_a_rewritten_chain_is_refused(path: Path, clock: Clock) -> None:
    approve(path, clock)
    record(path, clock)
    lines = lines_of(path)
    obj = json.loads(lines[0])
    obj["settings"] = "55" * 32
    lines[0] = json.dumps(obj).encode()
    rechain(path, lines)
    with pytest.raises(LedgerError, match=r"^line 2: settings_differs$"):
        ledger.verify(path)


def test_swapped_approval_from_other_settings_is_refused(path: Path, clock: Clock) -> None:
    """A run made under settings B claims, by a rewritten line, the approval for settings A."""
    approve(path, clock)  # seq 1: settings A
    other = config("count_mask_below = 10", "count_mask_below = 20")
    approve(path, clock, cfg=other)  # seq 2: settings B
    assert record(path, clock, cfg=other, approval=2).decision == "approved"
    lines = lines_of(path)
    obj = json.loads(lines[2])
    obj["approval"] = 1
    lines[2] = json.dumps(obj).encode()
    rechain(path, lines)
    with pytest.raises(LedgerError, match=r"^line 3: settings_differs$"):
        ledger.verify(path)


def test_swapped_approval_without_a_rewrite_is_refused_by_check(path: Path, clock: Clock) -> None:
    approve(path, clock)  # settings A
    other = config("count_mask_below = 10", "count_mask_below = 20")
    assert record(path, clock, cfg=other, approval=1).decision == "refused"
    with pytest.raises(BindingError, match=r"^settings_differs$"):
        check(path, cfg=other)


def test_replayed_approval_line_is_refused(path: Path, clock: Clock) -> None:
    """The approval line copied to the end, to be claimed by a second run."""
    approve(path, clock)
    record(path, clock)
    lines = lines_of(path)
    path.write_bytes(path.read_bytes() + lines[0] + b"\n")
    with pytest.raises(LedgerError, match=r"^line 3: bad_seq$"):
        ledger.verify(path)


def test_replayed_approval_with_a_rewritten_chain_is_refused(path: Path, clock: Clock) -> None:
    """A second run marked approved on the used approval: the ledger refuses it."""
    approve(path, clock)
    record(path, clock)
    record(path, clock, data=OTHER_REAL)  # refused: approval_used
    lines = lines_of(path)
    obj = json.loads(lines[2])
    obj["decision"] = "approved"
    lines[2] = json.dumps(obj).encode()
    rechain(path, lines)
    with pytest.raises(LedgerError, match=r"^line 3: approval_used$"):
        ledger.verify(path)


def test_a_bound_run_flipped_to_refused_is_refused(path: Path, clock: Clock) -> None:
    """Flipping the decision would free the approval for another run."""
    approve(path, clock)
    record(path, clock)
    lines = lines_of(path)
    obj = json.loads(lines[1])
    obj["decision"] = "refused"
    lines[1] = json.dumps(obj).encode()
    rechain(path, lines)
    with pytest.raises(LedgerError, match=r"^line 2: run_decision$"):
        ledger.verify(path)


def test_a_run_pointing_at_a_later_line_is_refused(path: Path, clock: Clock) -> None:
    record(path, clock, approval=0)
    approve(path, clock)
    lines = lines_of(path)
    obj = json.loads(lines[0])
    obj["approval"] = 2
    lines[0] = json.dumps(obj).encode()
    rechain(path, lines)
    with pytest.raises(LedgerError, match=r"^line 1: bad_approval$"):
        ledger.verify(path)


def test_binding_fields_on_another_purpose_are_refused(path: Path, clock: Clock) -> None:
    approve(path, clock)
    lines = lines_of(path)
    obj = json.loads(lines[0])
    obj["purpose"] = "shape"
    lines[0] = json.dumps(obj).encode()
    rechain(path, lines)
    with pytest.raises(LedgerError, match=r"^line 1: bad_keys$"):
        ledger.verify(path)


def test_bind_codes_come_in_the_documented_order(path: Path, clock: Clock) -> None:
    """Commit first, then settings, images, entry, shape: a run that differs in several says the
    first."""
    ledger.append(path, **_fields(clock))
    every = {"shape": "55" * 32, "settings": "55" * 32, "images": "55" * 32, "entry": "55" * 32}
    expected = ["commit_differs", "settings_differs", "images_differs", "entry_differs"]
    expected += ["shape_differs"]
    changes: dict[str, Any] = {"commit": OTHER_COMMIT, **every}
    for code, name in zip(
        expected, ["commit", "settings", "images", "entry", "shape"], strict=True
    ):
        with pytest.raises(LedgerError, match=rf"^{code}$"):
            ledger.append(path, **_run_fields(clock, **changes))
        del changes[name]
    ledger.append(path, **_run_fields(clock))
    assert list(ledger.BIND_CODES[1:6]) == expected


def test_binding_bytes_is_exact_and_leaves_out_the_commit() -> None:
    bound = binding.Binding(
        commit=COMMIT, shape="11" * 32, settings="22" * 32, images="33" * 32, entry="44" * 32
    )
    expected = "binding\n" + "".join(
        f"{name} {digit * 32}\n"
        for name, digit in (("shape", "11"), ("settings", "22"), ("images", "33"), ("entry", "44"))
    )
    assert binding.binding_bytes(bound) == expected.encode("ascii")
    assert binding.binding_hash(bound) == hashlib.sha256(expected.encode("ascii")).hexdigest()
    other = binding.Binding(OTHER_COMMIT, *(getattr(bound, n) for n in binding._CONFIRMED))
    assert binding.binding_hash(other) == binding.binding_hash(bound)
    for name in binding._CONFIRMED:
        changed = binding.Binding(**{**bound.__dict__, name: "55" * 32})
        assert binding.binding_hash(changed) != binding.binding_hash(bound)
