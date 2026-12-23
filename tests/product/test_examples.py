"""The shipped examples, run through the real command line: shape, approve, run, check."""

import io
import re
import shutil
import sys
from pathlib import Path

import pytest

from agent_airlock import binding, cli, ledger, owner, pins
from agent_airlock.config import load_config
from agent_airlock.export import parse_export
from agent_airlock.shape import shape_hash

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
CONFIG = EXAMPLES / "airlock.toml"
EXPORT = EXAMPLES / "export.tsv"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


OWNER = owner.parse((EXAMPLES / "owner.toml").read_bytes())


@pytest.fixture(autouse=True)
def owner_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """The example's owner settings, as if they lay in their trusted place."""
    data = (EXAMPLES / "owner.toml").read_bytes()
    monkeypatch.setattr(pins, "read_trusted", lambda _name: data)


def run(*args: str, config: Path = CONFIG) -> int:
    return cli.main(["--config", str(config), *args])


def example_hash() -> str:
    cells, findings = parse_export(EXPORT.read_bytes(), load_config(CONFIG, OWNER).export)
    assert findings == ()
    return shape_hash(cells)


def approve(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Path:
    """Shape and approve the example through the command line; return the ledger."""
    shape_file = tmp_path / "shape.tsv"
    ledger_file = tmp_path / "ledger.jsonl"
    assert run("shape", str(EXPORT), "--out", str(shape_file)) == cli.EXIT_OK
    out = capsys.readouterr().out
    printed = re.search(r"^shape ([0-9a-f]{64})$", out, re.MULTILINE)
    assert printed is not None
    assert printed.group(1) == example_hash()
    # The binding hash is the last line, the only one of its form; content lines are indented.
    shown = re.fullmatch(r"binding ([0-9a-f]{64})", out.splitlines()[-1])
    assert shown is not None
    assert len(re.findall(r"^binding ", out, re.MULTILINE)) == 1
    # approve needs a preview of the commit; here the library records what `airlock preview`
    # does on a runner host (tests/product/test_preview_run.py runs that for real).
    config = load_config(CONFIG, OWNER)
    binding.record_preview(
        ledger_file, config, commit=COMMIT, image=config.image_digests[0],
        shape_hash=example_hash(), standin="0" * 64, by="maintainer",
    )  # fmt: skip
    approve = ["approve", str(shape_file), "--binding-hash", shown.group(1)]
    approve += ["--commit", COMMIT, "--ledger", str(ledger_file), "--by", "maintainer"]
    approve += ["--vault", "rehearsal"]
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sys, "stdin", io.StringIO("yes\n"))  # the person confirms
        assert run(*approve) == cli.EXIT_OK
    assert capsys.readouterr().out.endswith("approval 2\n")
    return ledger_file


def record(ledger_file: Path, data: bytes) -> str:
    """What the planned `airlock run` does once a run ends; returns the decision recorded."""
    config = load_config(CONFIG, OWNER)
    start = binding.start_run(
        ledger_file,
        config,
        commit=COMMIT,
        image=config.image_digests[0],
        vault="rehearsal",
        approval=2,
        by="runner",
    )
    entry = binding.record_run(
        ledger_file, config, data, file="export.tsv", start=start.seq, by="runner"
    )
    return entry.decision


def test_shape_approve_run_check_succeed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger_file = approve(tmp_path, capsys)
    assert record(ledger_file, EXPORT.read_bytes()) == "approved"
    assert run("check", str(EXPORT), "--ledger", str(ledger_file)) == cli.EXIT_OK
    assert "matches approval 2" in capsys.readouterr().out
    assert run("ledger-verify", str(ledger_file)) == cli.EXIT_OK
    assert capsys.readouterr().out.startswith("4 entries; head ")


def test_check_refuses_a_changed_export(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ledger_file = approve(tmp_path, capsys)
    changed = tmp_path / "export.tsv"
    changed.write_bytes(EXPORT.read_bytes().replace(b"Linear model", b"Other model"))
    assert record(ledger_file, changed.read_bytes()) == "refused"
    check = ["check", str(changed), "--ledger", str(ledger_file), "--shape"]
    assert run(*check, str(tmp_path / "shape.tsv")) == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert out.startswith("refused: binding: shape_differs\nrefused: line 6: shape_label")


def test_check_refuses_an_export_without_a_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger_file = approve(tmp_path, capsys)
    assert run("check", str(EXPORT), "--ledger", str(ledger_file)) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: binding: not_recorded\n"


def test_check_refuses_a_second_run_on_one_approval(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger_file = approve(tmp_path, capsys)
    assert record(ledger_file, EXPORT.read_bytes()) == "approved"
    second = tmp_path / "export.tsv"
    second.write_bytes(EXPORT.read_bytes().replace(b"\t250\n", b"\t260\n"))
    with pytest.raises(ledger.LedgerError, match="approval_used"):
        record(ledger_file, second.read_bytes())
    assert run("check", str(second), "--ledger", str(ledger_file)) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: binding: not_recorded\n"


def test_check_refuses_after_the_settings_changed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ledger_file = approve(tmp_path, capsys)
    assert record(ledger_file, EXPORT.read_bytes()) == "approved"
    changed = tmp_path / "airlock.toml"
    shutil.copyfile(CONFIG, changed)
    changed.write_bytes(changed.read_bytes().replace(b"max_lines = 100", b"max_lines = 99"))
    check = ["check", str(EXPORT), "--ledger", str(ledger_file)]
    assert run(*check, config=changed) == cli.EXIT_REFUSED
    assert capsys.readouterr().out == "refused: binding: settings_differs\n"
