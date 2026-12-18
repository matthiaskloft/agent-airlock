"""The command line end to end: shape on stand-in data, then check of a later export."""

from __future__ import annotations

import hashlib
import os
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
cpus = "1"
time_limit = 600
output_size = "16m"
output_entries = 1000
log_size = "256k"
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
    tmp_path: Path, text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "airlock.toml"
    config.write_bytes(text.encode("latin-1"))
    assert cli.main(["--config", str(config), "ledger-verify", str(tmp_path / "l")]) == 2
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
    assert check(project, real, str(link), digest) == cli.EXIT_USAGE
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
