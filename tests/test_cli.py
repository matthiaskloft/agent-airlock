"""The command line end to end: shape on stand-in data, then check of a later export."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from agent_airlock import cli, export, shape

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
entry = ["true"]
steps = ["read", "export"]
memory = "1g"
pids = 64
"""

HEADER = "table\trow\tcolumn\tkind\tvalue\n"
PREVIEW = HEADER + "tab1\trow_a\tn\tn\t120\ntab1\trow_a\tslope\testimate\t1.234e-02\n"
REAL = HEADER + "tab1\trow_a\tn\tn\t3400\ntab1\trow_a\tslope\testimate\t-9.870e-01\n"
EXTRA_LINE = REAL + "tab1\trow_b\tn\tn\t10\n"
TOO_PRECISE = HEADER + "tab1\trow_a\tn\tn\t3400\ntab1\trow_a\tslope\testimate\t-9.8701e-01\n"


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "airlock.toml").write_bytes(CONFIG.encode())
    return tmp_path


def run(project: Path, *args: str) -> int:
    return cli.main(["--config", str(project / "airlock.toml"), *args])


def write(project: Path, name: str, text: str) -> str:
    path = project / name
    path.write_bytes(text.encode())
    return str(path)


def make_shape(project: Path) -> tuple[str, str]:
    """Write the approved shape from the preview; return its path and hash."""
    preview = write(project, "preview.tsv", PREVIEW)
    shape_file = project / "approved.shape"
    assert run(project, "shape", preview, "--out", str(shape_file)) == cli.EXIT_OK
    cells, findings = shape.parse_shape(shape_file.read_bytes())
    assert not findings
    return str(shape_file), shape.shape_hash(cells)


def check(project: Path, real: str, shape_file: str, digest: str) -> int:
    return run(project, "check", real, "--shape", shape_file, "--shape-hash", digest)


def test_shape_then_matching_export_passes(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shape_file, digest = make_shape(project)
    real = write(project, "export.tsv", REAL)
    capsys.readouterr()
    assert check(project, real, shape_file, digest) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert f"matches shape {digest}; all rules passed" in out
    settings = (
        "settings: count_mask_below=10 count_base=1 n_base=10 estimate_digits=4 max_lines=100\n"
    )
    settings_hash = hashlib.sha256(settings.encode("ascii")).hexdigest()
    assert settings + f"settings {settings_hash}\nmatches shape {digest}" in out


def test_shape_prints_settings_before_the_shape_hash(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    preview = write(project, "preview.tsv", PREVIEW)
    assert run(project, "shape", preview) == cli.EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert lines[-3].startswith("settings: count_mask_below=10 count_base=1 ")
    assert re.fullmatch("settings [0-9a-f]{64}", lines[-2])
    assert re.fullmatch("shape [0-9a-f]{64}", lines[-1])


def test_shape_file_with_other_hash_is_refused(project: Path) -> None:
    shape_file, digest = make_shape(project)
    real = write(project, "export.tsv", REAL)
    other = ("0" if digest[0] != "0" else "1") + digest[1:]
    assert check(project, real, shape_file, other) == cli.EXIT_REFUSED


def test_swapped_shape_file_is_refused(project: Path) -> None:
    shape_file, digest = make_shape(project)
    real = write(project, "export.tsv", EXTRA_LINE)
    Path(shape_file).write_bytes(Path(shape_file).read_bytes() + b"tab1\trow_b\tn\tn\t\n")
    assert check(project, real, shape_file, digest) == cli.EXIT_REFUSED


@pytest.mark.parametrize("bad", ["", "A" * 64, "a" * 63, "g" * 64])
def test_malformed_shape_hash(project: Path, bad: str) -> None:
    shape_file, _ = make_shape(project)
    real = write(project, "export.tsv", REAL)
    assert check(project, real, shape_file, bad) == cli.EXIT_USAGE


def test_shape_hash_is_required(project: Path) -> None:
    shape_file, _ = make_shape(project)
    real = write(project, "export.tsv", REAL)
    with pytest.raises(SystemExit):
        run(project, "check", real, "--shape", shape_file)


def test_oversized_export_is_refused_before_reading(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shape_file, digest = make_shape(project)
    big = project / "export.tsv"
    big.write_bytes(b"x" * (export.max_bytes(100) + 1))
    capsys.readouterr()
    assert check(project, str(big), shape_file, digest) == cli.EXIT_REFUSED
    assert "too_large" in capsys.readouterr().out
    assert run(project, "shape", str(big)) == cli.EXIT_REFUSED


@pytest.mark.parametrize("text", [EXTRA_LINE, TOO_PRECISE, REAL.replace("slope", "other")])
def test_export_that_differs_is_refused(
    project: Path, text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    shape_file, digest = make_shape(project)
    capsys.readouterr()
    real = write(project, "export.tsv", text)
    assert check(project, real, shape_file, digest) == cli.EXIT_REFUSED
    out = capsys.readouterr().out
    assert "refused" in out
    assert "passed" not in out
    # Nothing from the refused file is shown.
    assert "9.87" not in out and "3400" not in out


def test_invalid_shape_file_is_refused(project: Path) -> None:
    real = write(project, "export.tsv", REAL)
    bad_shape = write(project, "approved.shape", "not a shape\n")
    assert check(project, real, bad_shape, "a" * 64) == cli.EXIT_REFUSED


def test_missing_config_is_a_usage_error(tmp_path: Path) -> None:
    assert cli.main(["--config", str(tmp_path / "absent.toml"), "doctor"]) == cli.EXIT_USAGE


def test_missing_export_is_a_usage_error(project: Path) -> None:
    assert run(project, "shape", str(project / "absent.tsv")) == cli.EXIT_USAGE


def test_ledger_verify_of_an_absent_ledger(project: Path) -> None:
    assert run(project, "ledger-verify", str(project / "ledger.jsonl")) == cli.EXIT_OK
