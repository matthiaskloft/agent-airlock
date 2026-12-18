"""The shipped examples, run through the real command line."""

import re
from pathlib import Path

import pytest

from agent_airlock import cli
from agent_airlock.config import load_config
from agent_airlock.export import parse_export
from agent_airlock.shape import shape_hash

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
CONFIG = EXAMPLES / "airlock.toml"
EXPORT = EXAMPLES / "export.tsv"


def check_takes_shape_hash() -> bool:
    """Ask the parser itself: does `check` know --shape-hash yet?"""
    probe = ["check", "x", "--shape", "y", "--shape-hash", "0" * 64]
    _, unknown = cli.build_parser().parse_known_args(probe)
    return "--shape-hash" not in unknown


def run(*args: str) -> int:
    return cli.main(["--config", str(CONFIG), *args])


def example_hash() -> str:
    cells, findings = parse_export(EXPORT.read_bytes(), load_config(CONFIG).export)
    assert findings == ()
    return shape_hash(cells)


def test_shape_then_check_succeed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    shape_file = tmp_path / "shape.tsv"
    assert run("shape", str(EXPORT), "--out", str(shape_file)) == cli.EXIT_OK
    printed = re.search(r"^shape ([0-9a-f]{64})$", capsys.readouterr().out, re.MULTILINE)
    assert printed is not None
    assert printed.group(1) == example_hash()

    check = ["check", str(EXPORT), "--shape", str(shape_file)]
    if check_takes_shape_hash():
        check += ["--shape-hash", example_hash()]
    assert run(*check) == cli.EXIT_OK
    assert "all rules passed" in capsys.readouterr().out


def test_check_refuses_a_changed_export(tmp_path: Path) -> None:
    shape_file = tmp_path / "shape.tsv"
    assert run("shape", str(EXPORT), "--out", str(shape_file)) == cli.EXIT_OK
    changed = tmp_path / "export.tsv"
    changed.write_bytes(EXPORT.read_bytes().replace(b"Linear model", b"Other model"))
    check = ["check", str(changed), "--shape", str(shape_file)]
    if check_takes_shape_hash():
        check += ["--shape-hash", example_hash()]
    assert run(*check) == cli.EXIT_REFUSED
