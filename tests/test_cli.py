"""The command line end to end: shape and approve on stand-in data, then check of a later export."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import io
import os
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import settingsfiles

from agent_airlock import binding, cli, export, ledger, owner, shape
from agent_airlock.config import Config, load_config, settings_text

pytestmark = pytest.mark.usefixtures("approvals_without_preview")

IMAGE = "sha256:" + "5e" * 32
COMMIT = "0123456789abcdef0123456789abcdef01234567"
VAULT = "real"

CONFIG = f"""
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
entry = ["true"]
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
digests = ["{IMAGE}"]
"""

HEADER = "table\trow\tcolumn\tkind\tvalue\n"
PREVIEW = HEADER + "tab1\trow_a\tn\tn\t120\ntab1\trow_a\tslope\testimate\t1.234e-02\n"
REAL = HEADER + "tab1\trow_a\tn\tn\t3400\ntab1\trow_a\tslope\testimate\t-9.870e-01\n"
EXTRA_LINE = REAL + "tab1\trow_b\tn\tn\t10\n"
TOO_PRECISE = HEADER + "tab1\trow_a\tn\tn\t3400\ntab1\trow_a\tslope\testimate\t-9.8701e-01\n"
T0 = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)


@pytest.fixture(autouse=True)
def answer(monkeypatch: pytest.MonkeyPatch) -> None:
    """The person at the terminal confirms every approval; tests that decline set their own."""
    monkeypatch.setattr(sys, "stdin", io.StringIO("yes\n" * 20))


def indented(text: str) -> str:
    return "".join(cli.INDENT + line + "\n" for line in text.splitlines())


PROMPT = f"record this approval for vault {VAULT}? type yes: "
FIRST = "changes: this is the first approval in this ledger\n"


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    settingsfiles.write(tmp_path, CONFIG)
    settingsfiles.trust(monkeypatch, tmp_path)
    return tmp_path


def effective(project: Path) -> Config:
    settings = owner.parse((project / "owner.toml").read_bytes())
    return load_config(project / "airlock.toml", settings)


def run(project: Path, *args: str) -> int:
    return cli.main(["--config", str(project / "airlock.toml"), *args])


def write(project: Path, name: str, text: str) -> str:
    path = project / name
    path.write_bytes(text.encode())
    return str(path)


def shape_hash_of(shape_file: str) -> str:
    cells, findings = shape.parse_shape(Path(shape_file).read_bytes())
    assert not findings
    return shape.shape_hash(cells)


def run_form(project: Path) -> str:
    """The run settings in their byte form (pinned exactly in test_binding.py)."""
    return binding.run_bytes(effective(project).run).decode("ascii")


def make_shape(project: Path) -> tuple[str, str]:
    """Write the approved shape from the preview; return its path and the binding hash shown."""
    preview = write(project, "preview.tsv", PREVIEW)
    shape_file = project / "approved.shape"
    assert run(project, "shape", preview, "--out", str(shape_file)) == cli.EXIT_OK
    config = effective(project)
    bound = binding.binding_of(config, shape_hash_of(str(shape_file)), "")
    return str(shape_file), binding.binding_hash(bound)


def approve(project: Path, shape_file: str, digest: str, commit: str = COMMIT) -> int:
    return run(
        project,
        "approve",
        shape_file,
        "--binding-hash",
        digest,
        "--commit",
        commit,
        "--vault",
        VAULT,
        "--ledger",
        str(project / "ledger.jsonl"),
        "--by",
        "tester",
    )


def record(project: Path, text: str, approval: int = 1) -> ledger.Entry:
    """What the planned `airlock run` does: record the start, then the export."""
    return run_recorded(project / "ledger.jsonl", effective(project), text.encode(), approval)


def run_recorded(path: Path, config: Config, data: bytes, approval: int = 1) -> ledger.Entry:
    start = binding.start_run(
        path, config, commit=COMMIT, image=IMAGE, vault=VAULT, approval=approval, by="runner"
    )
    return binding.record_run(path, config, data, file="export.tsv", start=start.seq, by="runner")


def check(project: Path, real: str, *more: str) -> int:
    return run(project, "check", real, "--ledger", str(project / "ledger.jsonl"), *more)


def approved_run(project: Path, text: str) -> str:
    """Shape and approve the preview, record a run that produced `text`; return its path."""
    shape_file, digest = make_shape(project)
    assert approve(project, shape_file, digest) == cli.EXIT_OK
    record(project, text)
    return write(project, "export.tsv", text)


def test_approve_then_matching_export_passes(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shape_file, digest = make_shape(project)
    capsys.readouterr()
    assert approve(project, shape_file, digest) == cli.EXIT_OK
    out = capsys.readouterr().out
    shape_digest = shape_hash_of(shape_file)
    assert f"shape {shape_digest}\n" in out
    assert indented(f"images\n{IMAGE}\n" + run_form(project)) in out
    assert out.endswith(
        f"binding {digest}\ncommit {COMMIT}\nvault {VAULT}\n{FIRST}{PROMPT}approval 1\n"
    )
    assert record(project, REAL).decision == "approved"
    real = write(project, "export.tsv", REAL)
    assert check(project, real) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert f"matches approval 1 (shape {shape_digest}, vault {VAULT}); all rules passed" in out
    settings = (
        "settings: count_mask_below=10 count_base=1 n_base=10 estimate_digits=4 max_lines=100\n"
    )
    settings_hash = hashlib.sha256(settings.encode("ascii")).hexdigest()
    assert indented(settings) + f"settings {settings_hash}\nmatches approval 1" in out
    # check writes nothing: the ledger holds the approval and the run only.
    assert len(ledger.verify(project / "ledger.jsonl")) == 3


def test_shape_shows_everything_it_binds_then_the_binding_hash(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    preview = write(project, "preview.tsv", PREVIEW)
    assert run(project, "shape", preview) == cli.EXIT_OK
    out = capsys.readouterr().out
    lines = out.splitlines()
    names = ["shape", "settings", "images", "run", "limits", "binding"]
    for line, name in zip(lines[-6:], names, strict=True):
        assert re.fullmatch(name + " [0-9a-f]{64}", line)
    assert lines[-7] == cli.COMMIT_NOTE
    config = effective(project)
    bound = settings_text(config.export) + "\n" + f"images\n{IMAGE}\n" + run_form(project)
    bound += "limits\nruns_per_day 2\n"
    label = "not bound, a label only, the project's name:\n" + indented("project example")
    shown = indented(bound) + cli.LIMITS_NOTE + "\n" + label + cli.COMMIT_NOTE
    assert "an approval binds the shape above and:\n" + shown in out
    _, digest = make_shape(project)
    assert lines[-1] == f"binding {digest}"
    # Only the kit's own lines start at column 0; everything from a file is indented.
    own = [line for line in lines if line and not line.startswith(cli.INDENT)]
    assert own == [
        "an approval binds the shape above and:",
        cli.LIMITS_NOTE,
        "not bound, a label only, the project's name:",
        cli.COMMIT_NOTE,
        *lines[-6:],
    ]


def kit_lines(out: str) -> list[str]:
    return [line for line in out.splitlines() if line and not line.startswith(cli.INDENT)]


def test_an_entry_argument_cannot_plant_a_binding_line(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An argument `binding <hash>` in [run] entry is shown indented, never as the kit's line;
    and approving the planted hash is refused before anything is written."""
    planted = "ab" * 32
    settingsfiles.write(
        project, CONFIG.replace('entry = ["true"]', f'entry = ["true", "binding {planted}"]')
    )
    preview = write(project, "preview.tsv", PREVIEW)
    shape_file = str(project / "approved.shape")
    assert run(project, "shape", preview, "--out", shape_file) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert f"{cli.INDENT}binding {planted}\n" in out
    real = [line for line in kit_lines(out) if line.startswith("binding")]
    assert real == [out.splitlines()[-1]]
    assert real[0] != f"binding {planted}"
    assert approve(project, shape_file, planted) == cli.EXIT_REFUSED
    assert not (project / "ledger.jsonl").exists()


def test_a_table_cannot_imitate_a_binding_line(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A sparse table with a row `binding` and a column named like a hash is shown indented."""
    sparse = HEADER + "tab1\tbinding\t" + "a" * 64 + "\tn\t120\n"
    assert run(project, "shape", write(project, "preview.tsv", sparse)) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "a" * 64 in out
    own = kit_lines(out)
    assert [line for line in own if line.startswith("binding")] == [out.splitlines()[-1]]


def test_approve_shows_what_it_approves_and_asks_first(
    project: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    shape_file, digest = make_shape(project)
    capsys.readouterr()
    for answer in ("no\n", "", "yes please\n"):
        monkeypatch.setattr(sys, "stdin", io.StringIO(answer))
        assert approve(project, shape_file, digest) == cli.EXIT_REFUSED
        out = capsys.readouterr().out
        assert f"binding {digest}\ncommit {COMMIT}\nvault {VAULT}\n{FIRST}{PROMPT}" in out
        assert out.endswith("not approved: nothing was written\n")
        assert not (project / "ledger.jsonl").exists()
    monkeypatch.setattr(sys, "stdin", io.StringIO("yes\n"))
    assert approve(project, shape_file, digest) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert f"{cli.INDENT}row_a  n  estimate\n" in out  # the shape itself, indented
    assert out.endswith(f"{PROMPT}approval 1\n")


def test_approving_the_same_binding_twice_is_refused(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shape_file, digest = make_shape(project)
    assert approve(project, shape_file, digest) == cli.EXIT_OK
    capsys.readouterr()
    assert approve(project, shape_file, digest) == cli.EXIT_REFUSED
    assert capsys.readouterr().out.endswith("refused: ledger: duplicate_approval\n")


def test_a_ledger_that_would_grow_too_large_is_a_usage_error(
    project: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    shape_file, digest = make_shape(project)
    monkeypatch.setattr(ledger, "MAX_LEDGER_BYTES", 10)
    capsys.readouterr()
    assert approve(project, shape_file, digest) == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert "size limit" in err
    assert "cannot read" not in err


def test_a_torn_last_line_is_reported_with_what_to_do(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    approved_run(project, REAL)
    path = project / "ledger.jsonl"
    path.write_bytes(path.read_bytes() + b'{"seq":3')
    capsys.readouterr()
    assert check(project, str(project / "export.tsv")) == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert out.startswith("refused: ledger: line 4: torn_last_line\n")
    assert "remove it" in out
    assert run(project, "ledger-verify", str(path)) == cli.EXIT_REFUSED
    assert capsys.readouterr().out.startswith("refused: line 4: torn_last_line\n")


def test_check_validates_shape_even_on_a_pass(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real = approved_run(project, REAL)
    assert check(project, real, "--shape", str(project)) == cli.EXIT_USAGE
    bad = write(project, "bad.shape", "not a shape\n")
    assert check(project, real, "--shape", bad) == cli.EXIT_USAGE
    assert "--shape is not a valid shape file" in capsys.readouterr().err
    assert check(project, real, "--shape", str(project / "approved.shape")) == cli.EXIT_OK


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("count_mask_below = 10", "count_mask_below = 20"),
        ('entry = ["true"]', 'entry = ["false"]'),
        ('memory = "1g"', 'memory = "2g"'),
        (f'digests = ["{IMAGE}"]', f'digests = ["{IMAGE}", "sha256:{"7a" * 32}"]'),
    ],
)
def test_approve_refuses_a_configuration_changed_since_shape(
    project: Path, old: str, new: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """The person confirms the binding hash `shape` showed: a configuration swapped in between
    is refused before anything is written."""
    shape_file, digest = make_shape(project)
    settingsfiles.write(project, CONFIG.replace(old, new))
    capsys.readouterr()
    assert approve(project, shape_file, digest) == cli.EXIT_REFUSED
    assert "binding hash" in capsys.readouterr().out
    assert not (project / "ledger.jsonl").exists()


def test_approve_refuses_a_shape_file_with_another_hash(project: Path) -> None:
    shape_file, digest = make_shape(project)
    other = ("0" if digest[0] != "0" else "1") + digest[1:]
    assert approve(project, shape_file, other) == cli.EXIT_REFUSED
    assert not (project / "ledger.jsonl").exists()


def test_approve_refuses_a_swapped_shape_file(project: Path) -> None:
    shape_file, digest = make_shape(project)
    Path(shape_file).write_bytes(Path(shape_file).read_bytes() + b"tab1\trow_b\tn\tn\t\n")
    assert approve(project, shape_file, digest) == cli.EXIT_REFUSED
    assert not (project / "ledger.jsonl").exists()


@pytest.mark.parametrize("bad", ["", "A" * 64, "a" * 63, "g" * 64])
def test_approve_refuses_a_malformed_binding_hash(project: Path, bad: str) -> None:
    shape_file, _ = make_shape(project)
    assert approve(project, shape_file, bad) == cli.EXIT_USAGE


def test_approve_usage_errors_are_not_refusals(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shape_file, _ = make_shape(project)
    capsys.readouterr()
    assert approve(project, shape_file, "A" * 64) == cli.EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "approve: --binding-hash is not 64 lower-case hex digits\n"


@pytest.mark.parametrize("bad", ["", COMMIT.upper(), COMMIT[:39], COMMIT + "0"])
def test_approve_refuses_a_malformed_commit(project: Path, bad: str) -> None:
    shape_file, digest = make_shape(project)
    assert approve(project, shape_file, digest, commit=bad) == cli.EXIT_USAGE


def test_approve_refuses_a_malformed_name(project: Path) -> None:
    shape_file, digest = make_shape(project)
    args = ["approve", shape_file, "--binding-hash", digest, "--commit", COMMIT, "--vault", VAULT]
    args += ["--ledger", str(project / "ledger.jsonl"), "--by", "Not A Name"]
    assert run(project, *args) == cli.EXIT_USAGE


@pytest.mark.parametrize(
    "bad", ["", "Real", "1a", "a_b", "a b", "a" * 33, "real\n", "real\nbinding " + "0" * 64]
)
def test_approve_refuses_a_malformed_vault_label(
    project: Path, capsys: pytest.CaptureFixture[str], bad: str
) -> None:
    """The label is printed at column 0 among the kit's own lines, so only the pattern gets in."""
    shape_file, digest = make_shape(project)
    capsys.readouterr()
    args = ["approve", shape_file, "--binding-hash", digest, "--commit", COMMIT, "--vault", bad]
    args += ["--ledger", str(project / "ledger.jsonl"), "--by", "tester"]
    assert run(project, *args) == cli.EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == f"approve: {cli.VAULT_TEXT}\n"
    assert not (project / "ledger.jsonl").exists()


def test_approve_refuses_an_invalid_shape_file(project: Path) -> None:
    bad_shape = write(project, "approved.shape", "not a shape\n")
    assert approve(project, bad_shape, "a" * 64) == cli.EXIT_REFUSED


def test_approve_refuses_a_broken_ledger(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shape_file, digest = make_shape(project)
    (project / "ledger.jsonl").write_bytes(b"garbage\n")
    capsys.readouterr()
    assert approve(project, shape_file, digest) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: ledger: line 1: bad_json\n"


@pytest.mark.parametrize("option", ["--binding-hash", "--commit", "--vault", "--ledger", "--by"])
def test_approve_options_are_required(project: Path, option: str) -> None:
    shape_file, digest = make_shape(project)
    args = {"--binding-hash": digest, "--commit": COMMIT, "--vault": VAULT}
    args |= {"--ledger": str(project / "ledger.jsonl"), "--by": "tester"}
    del args[option]
    with pytest.raises(SystemExit):
        run(project, "approve", shape_file, *(x for pair in args.items() for x in pair))


def test_check_needs_a_ledger(project: Path) -> None:
    real = write(project, "export.tsv", REAL)
    with pytest.raises(SystemExit):
        run(project, "check", real)


def test_check_without_an_approval_is_refused(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real = write(project, "export.tsv", REAL)
    capsys.readouterr()
    assert check(project, real) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: binding: not_recorded\n"


def test_check_refuses_an_export_of_another_run(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    approved_run(project, REAL)
    other = write(project, "other.tsv", REAL.replace("3400", "3410"))
    capsys.readouterr()
    assert check(project, other) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: binding: not_recorded\n"


def test_check_refuses_after_the_settings_changed(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real = approved_run(project, REAL)
    settingsfiles.write(project, CONFIG.replace("estimate_digits = 4", "estimate_digits = 5"))
    capsys.readouterr()
    # The export no longer passes the rules; with rules that it does pass the binding refuses.
    assert check(project, real) == cli.EXIT_REFUSED
    settingsfiles.write(project, CONFIG.replace("count_mask_below = 10", "count_mask_below = 20"))
    capsys.readouterr()
    assert check(project, real) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: binding: settings_differs\n"


def test_check_refuses_after_the_run_settings_changed(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real = approved_run(project, REAL)
    for old, new in (('entry = ["true"]', 'entry = ["false"]'), ("pids = 64", "pids = 65")):
        settingsfiles.write(project, CONFIG.replace(old, new))
        capsys.readouterr()
        assert check(project, real) == cli.EXIT_REFUSED
        assert capsys.readouterr().out == "refused: binding: run_differs\n"


def test_check_refuses_after_the_images_changed(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real = approved_run(project, REAL)
    more = f'digests = ["{IMAGE}", "sha256:{"7a" * 32}"]'
    settingsfiles.write(project, CONFIG.replace(f'digests = ["{IMAGE}"]', more))
    capsys.readouterr()
    assert check(project, real) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: binding: images_differs\n"


def test_oversized_export_is_refused_before_reading(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    big = project / "export.tsv"
    big.write_bytes(b"x" * (export.max_bytes(100) + 1))
    capsys.readouterr()
    assert check(project, str(big)) == cli.EXIT_REFUSED
    assert "too_large" in capsys.readouterr().out
    assert run(project, "shape", str(big)) == cli.EXIT_REFUSED


@pytest.mark.parametrize("text", [EXTRA_LINE, REAL.replace("slope", "other")])
def test_export_of_another_shape_is_refused(
    project: Path, text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    shape_file, digest = make_shape(project)
    assert approve(project, shape_file, digest) == cli.EXIT_OK
    assert record(project, text).decision == "refused"
    real = write(project, "export.tsv", text)
    capsys.readouterr()
    assert check(project, real, "--shape", shape_file) == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert out.startswith("refused: binding: shape_differs\nrefused: ")
    assert "passed" not in out
    # Nothing from the refused file is shown.
    assert "3400" not in out and "9.87" not in out


def test_export_that_breaks_a_rule_is_refused(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    approved_run(project, REAL)
    real = write(project, "export.tsv", TOO_PRECISE)
    capsys.readouterr()
    assert check(project, real) == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert out == "refused: line 3: bad_value (value)\n"


def test_a_second_run_on_one_approval_is_refused(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = approved_run(project, REAL)
    second_text = REAL.replace("3400", "3410")
    with pytest.raises(ledger.LedgerError, match="approval_used"):
        record(project, second_text)
    second = write(project, "second.tsv", second_text)
    capsys.readouterr()
    assert check(project, second) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: binding: not_recorded\n"
    # The first export still passes: the refused start wrote nothing.
    assert check(project, first) == cli.EXIT_OK


def test_check_refuses_a_broken_ledger(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    real = approved_run(project, REAL)
    path = project / "ledger.jsonl"
    path.write_bytes(path.read_bytes().replace(b'"by":"tester"', b'"by":"other"'))
    capsys.readouterr()
    assert check(project, real) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: ledger: line 2: bad_prev\n"


def test_missing_config_is_a_usage_error(project: Path) -> None:
    assert cli.main(["--config", str(project / "absent.toml"), "shape", "x"]) == cli.EXIT_USAGE


def test_missing_export_is_a_usage_error(project: Path) -> None:
    assert run(project, "shape", str(project / "absent.tsv")) == cli.EXIT_USAGE


def test_ledger_verify_of_an_absent_ledger(project: Path) -> None:
    assert run(project, "ledger-verify", str(project / "ledger.jsonl")) == cli.EXIT_OK


@pytest.mark.parametrize(
    "text",
    [
        "x = " + "[" * 100000,  # RecursionError inside tomllib
        "x = " + "1" * 5000,  # ValueError: integer string too long
        "\n" * (64 * 1024 + 1),  # above the size limit
        "\xff",  # the byte 0xff: not UTF-8
    ],
)
def test_hostile_config_is_a_usage_error(
    project: Path, text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (project / "airlock.toml").write_bytes(text.encode("latin-1"))
    assert run(project, "shape", str(project / "l")) == 2
    err = capsys.readouterr().err
    assert err.startswith("configuration: ") and err.count("\n") == 1


def test_unwritable_out_is_a_usage_error(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    preview = write(project, "preview.tsv", PREVIEW)
    target = project / "absent" / "folder" / "approved.shape"
    capsys.readouterr()
    assert run(project, "shape", preview, "--out", str(target)) == cli.EXIT_USAGE
    assert capsys.readouterr().err == "cannot write the shape file\n"


def test_at_most_twenty_findings_are_printed(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = "".join(f"tab1\trow{i}\tn\tn\t7\n" for i in range(50))
    bad = write(project, "export.tsv", HEADER + lines)
    capsys.readouterr()
    assert run(project, "shape", bad) == cli.EXIT_REFUSED
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 21
    assert all(line.startswith("refused: line ") for line in out[:20])
    assert out[20] == "and 30 more"


def test_twenty_findings_have_no_more_line(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = "".join(f"tab1\trow{i}\tn\tn\t7\n" for i in range(20))
    bad = write(project, "export.tsv", HEADER + lines)
    capsys.readouterr()
    assert run(project, "shape", bad) == cli.EXIT_REFUSED
    assert len(capsys.readouterr().out.splitlines()) == 20


def symlink_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("this platform cannot create a symlink here")


def test_symlinked_export_is_not_read(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = Path(write(project, "preview.tsv", PREVIEW))
    link = project / "link.tsv"
    symlink_or_skip(link, target)
    capsys.readouterr()
    assert run(project, "shape", str(link)) == cli.EXIT_USAGE
    assert "not_regular" in capsys.readouterr().err


def test_symlinked_shape_and_config_are_not_read(project: Path) -> None:
    shape_file, digest = make_shape(project)
    real = write(project, "export.tsv", REAL)
    link = project / "link.shape"
    symlink_or_skip(link, Path(shape_file))
    assert approve(project, str(link), digest) == cli.EXIT_USAGE
    config_link = project / "link.toml"
    config_link.symlink_to(project / "airlock.toml")
    assert cli.main(["--config", str(config_link), "shape", real]) == cli.EXIT_USAGE


def test_folder_as_export_is_not_read(project: Path) -> None:
    assert run(project, "shape", str(project)) == cli.EXIT_USAGE


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_fifo_export_does_not_hang(project: Path) -> None:
    fifo = project / "pipe.tsv"
    os.mkfifo(fifo)
    assert run(project, "shape", str(fifo)) == cli.EXIT_USAGE
    assert run(project, "ledger-verify", str(fifo)) == cli.EXIT_USAGE


def test_approve_to_an_unwritable_ledger_is_a_usage_error(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shape_file, digest = make_shape(project)
    args = ["approve", shape_file, "--binding-hash", digest, "--commit", COMMIT, "--by", "tester"]
    args += ["--vault", VAULT]
    capsys.readouterr()
    assert run(project, *args, "--ledger", str(project / "absent" / "l.jsonl")) == cli.EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.err == "cannot lock the ledger file; nothing was written\n"
    assert captured.out.endswith(PROMPT)  # shown and confirmed, then the write failed


def test_ctrl_c_is_a_message_not_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from kitlauncher import write_config

    path, _ = write_config(tmp_path)
    settingsfiles.trust(monkeypatch, tmp_path)

    def interrupted(*_a: object) -> int:
        raise KeyboardInterrupt

    parser = cli.build_parser
    monkeypatch.setattr(
        cli,
        "build_parser",
        lambda: _with_func(parser(), "ledger-verify", interrupted),
    )
    code = cli.main(["--config", str(path), "ledger-verify", str(tmp_path / "l.jsonl")])
    err = capsys.readouterr().err
    assert code == cli.EXIT_USAGE
    assert err.startswith("interrupted: ") and "airlock clear" in err and "Traceback" not in err


def _with_func(parser: argparse.ArgumentParser, name: str, func: object) -> argparse.ArgumentParser:
    for action in parser._subparsers._group_actions:  # type: ignore[union-attr]
        action.choices[name].set_defaults(func=func)  # type: ignore[index]
    return parser


def test_clear_removes_run_containers_then_empties_the_area(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import contextlib

    from agent_airlock import runner

    order: list[str] = []
    monkeypatch.setattr(runner, "run_lock", contextlib.nullcontext)
    monkeypatch.setattr(runner, "_call", lambda argv, _l: (0, b"airlock-run-0123456789abcdef\n"))
    monkeypatch.setattr(runner, "remove_container", lambda _p, n: order.append("rm " + n))
    monkeypatch.setattr(runner, "restore_output_root", lambda _o, m: order.append(f"mode {m:o}"))
    monkeypatch.setattr(runner, "clear_output", lambda _o, _e: order.append("clear"))
    assert runner.clear_stuck(tmp_path, 10) == 1
    assert order == ["rm airlock-run-0123456789abcdef", "mode 700", "clear"]


def test_clear_touches_nothing_named_otherwise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import contextlib

    from agent_airlock import runner

    monkeypatch.setattr(runner, "run_lock", contextlib.nullcontext)
    monkeypatch.setattr(runner, "_call", lambda argv, _l: (0, b"airlock-run-evil; rm -rf /\n"))
    monkeypatch.setattr(runner, "clear_output", lambda *_a: pytest.fail("must not clear"))
    with pytest.raises(runner.RunnerError, match="cleanup_failed"):
        runner.clear_stuck(tmp_path, 10)


def test_agent_takes_a_command_after_double_dash() -> None:
    args = cli.build_parser().parse_args(["agent", "--", "claude", "--resume"])
    assert args.func is cli.cmd_agent
    assert args.agent_command[-2:] == ["claude", "--resume"]
    assert cli.build_parser().parse_args(["agent"]).agent_command == []


# --- what changed since the last approval, and the kept project file ---------------------------


@pytest.fixture
def fixed(project: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The fixed place (/var/lib/airlock) in a temporary folder; its owner and modes are the
    subject of test_zone.py."""
    from agent_airlock import zone

    base = project / "zone"
    for name in ("SHAPES_DIR", "PROJECTS_DIR", "APPROVED_DIR"):
        folder = base / name.lower()
        folder.mkdir(parents=True)
        monkeypatch.setattr(zone, name, folder.as_posix())
    monkeypatch.setattr(zone, "LEDGER_PATH", (base / "ledger.jsonl").as_posix())
    monkeypatch.setattr(zone, "check_place", lambda *a, **k: None)
    monkeypatch.setattr(zone, "_uid", lambda: 1001)
    return base


def approve_fixed(project: Path, commit: str = COMMIT) -> int:
    shape_file, digest = make_shape(project)
    args = ["approve", shape_file, "--binding-hash", digest, "--commit", commit, "--by", "tester"]
    args += ["--vault", VAULT]
    return run(project, *args, "--ledger", str(project / "zone" / "ledger.jsonl"))


def changes(out: str) -> str:
    return out[out.index("changes") : out.index(PROMPT)]


def test_approve_marks_what_changed_since_the_last_approval(
    project: Path, fixed: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert approve_fixed(project) == cli.EXIT_OK
    assert changes(capsys.readouterr().out) == FIRST
    # The project's part (entry, steps, code, pids, name) and the owner's (runs per day) change.
    text = CONFIG.replace('entry = ["true"]', 'entry = ["true", "x"]').replace("= 64", "= 63")
    text = text.replace('"analysis.R", "R"]', '"analysis.R"]')
    text = text.replace('"read", "export"', '"export"').replace(
        "runs_per_day = 2", "runs_per_day = 3"
    )
    settingsfiles.write(project, text.replace('name = "example"', 'name = "other"'))
    capsys.readouterr()
    assert approve_fixed(project, "89" * 20) == cli.EXIT_OK
    assert changes(
        capsys.readouterr().out
    ) == "changes since approval 1 (- then, + now):\n" + indented(
        f"- commit {COMMIT}\n+ commit {'89' * 20}\n- project example\n+ project other\n"
        "- code: R\n+ entry: x\n- pids 64\n+ pids 63\n- steps: read\n"
        "- runs_per_day 2\n+ runs_per_day 3"
    )


def test_approve_says_none_only_when_nothing_changed(
    project: Path, fixed: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert approve_fixed(project) == cli.EXIT_OK
    run_recorded(fixed / "ledger.jsonl", effective(project), REAL.encode())
    capsys.readouterr()
    assert approve_fixed(project) == cli.EXIT_OK
    assert changes(capsys.readouterr().out) == (
        "changes since approval 1 (- then, + now):\n" + indented("none")
    )


def renamed(project: Path, name: str) -> None:
    settingsfiles.write(project, CONFIG.replace('name = "example"', f'name = "{name}"'))


def test_a_refused_approval_leaves_the_record_of_the_last_one(
    project: Path, fixed: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only the name changes, so the ledger refuses a second unused approval; the approval after
    that is still compared with the one that counts."""
    assert approve_fixed(project) == cli.EXIT_OK
    renamed(project, "other")
    for _ in range(2):
        capsys.readouterr()
        assert approve_fixed(project) == cli.EXIT_REFUSED
        out = capsys.readouterr().out
        assert "duplicate_approval" in out
        assert changes(out) == "changes since approval 1 (- then, + now):\n" + indented(
            "- project example\n+ project other"
        )


def test_a_stop_before_the_record_is_kept_is_said(
    project: Path,
    fixed: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Approval 4 has the settings of approval 1 and another name; its record is never written.
    That of approval 1 has the right hashes and must not be taken for it."""
    from agent_airlock import zone

    assert approve_fixed(project) == cli.EXIT_OK
    run_recorded(fixed / "ledger.jsonl", effective(project), REAL.encode())

    def stop(*_: object) -> None:
        raise KeyboardInterrupt

    renamed(project, "other")
    with monkeypatch.context() as patch:
        patch.setattr(zone, "keep", stop)
        assert approve_fixed(project) == cli.EXIT_USAGE
    assert ledger.verify(fixed / "ledger.jsonl")[-1].seq == 4
    capsys.readouterr()
    renamed(project, "example")
    assert approve_fixed(project, "89" * 20) == cli.EXIT_OK
    assert "the settings of approval 4 were not kept in readable form" in changes(
        capsys.readouterr().out
    )


@pytest.mark.parametrize("damage", ["gone", "changed", "not_json", "planted_name"])
def test_kept_settings_that_do_not_match_the_ledger_are_not_used(
    project: Path, fixed: Path, capsys: pytest.CaptureFixture[str], damage: str
) -> None:
    """The ledger's hashes decide; what cannot be compared is said, never shown as no change."""
    assert approve_fixed(project) == cli.EXIT_OK
    (kept,) = (fixed / "approved_dir").iterdir()
    text = kept.read_text(encoding="ascii")
    settingsfiles.write(project, CONFIG.replace("pids = 64", "pids = 63"))
    if damage == "gone":
        kept.unlink()
    elif damage == "changed":
        assert "pids 64" in text
        kept.write_text(text.replace("pids 64", "pids 63"), encoding="ascii")
    elif damage == "not_json":
        kept.write_text("[" * 100000, encoding="ascii")
    else:
        kept.write_text(text.replace("example", "x\\nbinding y"), encoding="ascii")
    capsys.readouterr()
    assert approve_fixed(project, "89" * 20) == cli.EXIT_OK
    shown = changes(capsys.readouterr().out)
    assert shown.endswith(
        "the settings of approval 1 were not kept in readable form; by their hashes these parts"
        " differ: run\n"
    )
    assert "pids" not in shown


def test_an_approval_counts_when_the_settings_cannot_be_kept(
    project: Path, fixed: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (fixed / "approved_dir").rmdir()
    assert approve_fixed(project) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "note: the settings could not be kept in readable form" in out
    assert out.endswith("\napproval 1\n")
    assert len(ledger.verify(fixed / "ledger.jsonl")) == 1


def keep(project: Path, data: bytes, monkeypatch: pytest.MonkeyPatch) -> int:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    return cli.main(["project-keep"])


def test_a_sent_project_file_is_checked_and_kept_under_its_hash(
    project: Path, fixed: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data = (project / "airlock.toml").read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert keep(project, data, monkeypatch) == cli.EXIT_OK
    assert capsys.readouterr().out == f"project {digest}\n"
    path = fixed / "projects_dir" / f"{digest}.toml"
    assert path.read_bytes() == data
    preview = write(project, "preview.tsv", PREVIEW)
    assert cli.main(["--config", str(path), "shape", preview]) == cli.EXIT_OK
    path.write_bytes(data + b"\n")  # not the file it is named after any more
    capsys.readouterr()
    assert cli.main(["--config", str(path), "shape", preview]) == cli.EXIT_USAGE
    assert "does not have the hash" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("extra", "word"),
    [
        (b'[hosts.windows]\nrunner_distribution = "x"\n', "set by the owner"),
        (b"#" * 70000, "too large"),
        (b"\xff", "not UTF-8"),
    ],
)
def test_a_sent_project_file_the_owner_does_not_allow_is_not_kept(
    project: Path,
    fixed: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra: bytes,
    word: str,
) -> None:
    """The gate decides by the owner settings installed there, whatever the sender checked."""
    data = (project / "airlock.toml").read_bytes() + extra
    assert keep(project, data, monkeypatch) == cli.EXIT_USAGE
    assert word in capsys.readouterr().err
    assert list((fixed / "projects_dir").iterdir()) == []


def kept_request(project: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, list[str]]:
    """As from Windows: the project's file is kept by the gate, then approve names the kept one."""
    data = (project / "airlock.toml").read_bytes()
    assert keep(project, data, monkeypatch) == cli.EXIT_OK
    path = project / "zone" / "projects_dir" / f"{hashlib.sha256(data).hexdigest()}.toml"
    shape_file, digest = make_shape(project)
    return path, [
        *("--config", str(path), "approve", shape_file, "--binding-hash", digest),
        *("--commit", COMMIT, "--by", "tester", "--ledger", str(project / "zone/ledger.jsonl")),
        *("--vault", VAULT),
    ]


@pytest.mark.parametrize("when", ["before", "at the prompt"])
def test_an_approval_is_of_the_bytes_the_gate_checked_and_showed(
    project: Path,
    fixed: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    when: str,
) -> None:
    """The sender's file changes after it was sent, and the kept file between the check and the
    yes: what is recorded is what was shown, or nothing is."""
    path, args = kept_request(project, monkeypatch)
    want = effective(project)
    other = path.read_bytes().replace(b"pids = 64", b"pids = 63")
    assert other != path.read_bytes()

    def answer(*_: object) -> bool:
        path.write_bytes(other)
        return True

    settingsfiles.write(project, CONFIG.replace("pids = 64", "pids = 63"))
    (project / "owner.toml").write_bytes(settingsfiles.split(CONFIG)[0].encode())
    if when == "before":
        path.write_bytes(other)
    monkeypatch.setattr(cli, "_confirmed", answer)
    capsys.readouterr()
    code = cli.main(args)
    if when == "before":
        assert code == cli.EXIT_USAGE and not (fixed / "ledger.jsonl").exists()
        assert "does not have the hash" in capsys.readouterr().err
        return
    out = capsys.readouterr().out
    assert code == cli.EXIT_OK
    (entry,) = ledger.verify(fixed / "ledger.jsonl")
    assert entry.run == hashlib.sha256(binding.run_bytes(want.run)).hexdigest()
    assert f"\nrun {entry.run}\n" in out


def test_the_gate_decides_by_its_own_owner_settings_at_the_approval(
    project: Path, fixed: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A maximum lowered after the file was sent: approve refuses, whatever was checked before."""
    _, args = kept_request(project, monkeypatch)
    place = project / "owner.toml"
    place.write_bytes(place.read_bytes().replace(b"pids = 64", b"pids = 63"))
    monkeypatch.setattr(cli, "_confirmed", lambda *_: pytest.fail("nobody must be asked"))
    assert cli.main(args) == cli.EXIT_USAGE
    assert "run.pids is above the owner's maximum" in capsys.readouterr().err
    assert not (fixed / "ledger.jsonl").exists()


def test_the_projects_name_is_a_label_only(project: Path, tmp_path: Path) -> None:
    """It is not bound, so nothing but the display may use it: not the binding, the ledger, the
    container command and its name, the gate, or a check of an approved export."""
    from agent_airlock import runner

    class Nameless(Config):
        def __getattribute__(self, attribute: str) -> object:
            if attribute == "name":
                raise AssertionError("the project's name was used")
            return object.__getattribute__(self, attribute)

    known = effective(project)
    fields = {f.name: getattr(known, f.name) for f in dataclasses.fields(known)}
    nameless = Nameless(**fields)
    cells, _ = shape.parse_shape(
        shape.shape_bytes(export.parse_export(REAL.encode(), known.export)[0])
    )
    assert binding.binding_of(nameless, "ab" * 32, COMMIT) == binding.binding_of(
        known, "ab" * 32, COMMIT
    )
    path = tmp_path / "nameless.jsonl"
    binding.approve(path, nameless, cells, commit=COMMIT, vault=VAULT, by="tester")
    run_recorded(path, nameless, REAL.encode())
    real = write(project, "real.tsv", REAL)
    args = argparse.Namespace(export=real, ledger=path, shape=None)
    assert cli.cmd_check(nameless, args) == cli.EXIT_OK
    places = runner.RunPaths("/srv/code", "/srv/data", "/srv/out")
    commands = [
        runner.podman_argv(c, places, IMAGE, "airlock-run-" + "0" * 16) for c in (known, nameless)
    ]
    assert commands[0] == commands[1] and known.name not in commands[0]
    # Counter-test: showing the binding does use the name, and only shows it.
    with pytest.raises(AssertionError, match="name was used"):
        cli._print_binding(nameless, "ab" * 32)


def test_an_approval_holds_when_only_the_name_changes(project: Path) -> None:
    real = approved_run(project, REAL)
    settingsfiles.write(project, CONFIG.replace('name = "example"', 'name = "other"'))
    assert check(project, real) == cli.EXIT_OK


def test_an_approval_dies_with_a_change_of_the_owners_part(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The project's file stays as it is; only owner.toml changes, then only airlock.toml."""
    real = approved_run(project, REAL)
    settings, own = project / "owner.toml", project / "airlock.toml"
    before = settings.read_bytes(), own.read_bytes()
    assert check(project, real) == cli.EXIT_OK
    for path, old, new, part in (
        (settings, b"runs_per_day = 2", b"runs_per_day = 1", "limits"),
        (settings, b"count_mask_below = 10", b"count_mask_below = 20", "settings"),
        (settings, b"output_entries = 1000", b"output_entries = 999", "run"),
        (settings, b"5e5e", b"5e5f", "images"),
        (own, b"max_lines = 100", b"max_lines = 99", "settings"),
        (own, b"time_limit = 600", b"time_limit = 599", "run"),
    ):
        data = path.read_bytes()
        assert old in data
        path.write_bytes(data.replace(old, new, 1))
        capsys.readouterr()
        assert check(project, real) == cli.EXIT_REFUSED
        assert capsys.readouterr().out == f"refused: binding: {part}_differs\n"
        settings.write_bytes(before[0])
        own.write_bytes(before[1])
    assert check(project, real) == cli.EXIT_OK
