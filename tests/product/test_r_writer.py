"""The R reference writer, checked the way it is used: R writes the file, the gate reads it.

R runs for real (`Rscript --vanilla`). Every file is read by `agent_airlock.export.parse_export`.
Only invented numbers are formatted; no data is read.
"""

import subprocess
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path

import pytest

from agent_airlock.config import ExportRules
from agent_airlock.export import Cell, parse_export

pytestmark = pytest.mark.needs_r

WRITER = Path(__file__).resolve().parents[2] / "writers" / "r" / "airlock_export.R"
N_BASE = 10
COUNT_MASK_BELOW = 10
COUNT_BASE = 5

# name, R expression, the same number in Python (None: NA)
ESTIMATES: tuple[tuple[str, str, float | None], ...] = (
    ("zero", "0", 0.0),
    ("negzero", "-0", -0.0),
    ("one", "1", 1.0),
    ("tiny", "1e-99", 1e-99),
    ("tinyneg", "-2.5e-99", -2.5e-99),
    ("huge", "1.5e99", 1.5e99),
    ("hugeneg", "-1.5e99", -1.5e99),
    ("roundup", "9.9996", 9.9996),
    ("roundup8", "9.99999999", 9.99999999),
    ("sum", "0.1+0.2", 0.1 + 0.2),
    ("third", "1/3", 1 / 3),
    ("negative", "-123.456", -123.456),
    ("tie", "2.5", 2.5),
    ("na", "NA_real_", None),
    ("na_logical", "NA", None),
)
# name, R expression, expected text
WHOLE: tuple[tuple[str, str, str], ...] = (
    ("n_big", "airlock_n(100000, COUNT_MASK_BELOW, N_BASE)", "100000"),
    ("n_zero", "airlock_n(0, COUNT_MASK_BELOW, N_BASE)", "0"),
    ("n_small", "airlock_n(4, COUNT_MASK_BELOW, N_BASE)", "masked"),
    ("n_one", "airlock_n(1, COUNT_MASK_BELOW, N_BASE)", "masked"),
    ("n_nine", "airlock_n(9, COUNT_MASK_BELOW, N_BASE)", "masked"),
    ("n_threshold", "airlock_n(10, COUNT_MASK_BELOW, N_BASE)", "10"),
    ("n_just_above", "airlock_n(14, COUNT_MASK_BELOW, N_BASE)", "10"),
    ("n_rounded", "airlock_n(1234567, COUNT_MASK_BELOW, N_BASE)", "1234570"),
    ("n_int", "airlock_n(250L, COUNT_MASK_BELOW, N_BASE)", "250"),
    ("n_max", "airlock_n(999999990, COUNT_MASK_BELOW, N_BASE)", "999999990"),
    ("n_half_up", "airlock_n(25, COUNT_MASK_BELOW, N_BASE)", "30"),
    ("n_half_up_odd", "airlock_n(15, COUNT_MASK_BELOW, N_BASE)", "20"),
    ("n_below_half", "airlock_n(24, COUNT_MASK_BELOW, N_BASE)", "20"),
)
# name, R expression, expected text (mask_below 10, base 1: exact counts)
COUNTS: tuple[tuple[str, str, str], ...] = (
    ("c0", "0", "0"),
    ("c1", "1", "masked"),
    ("c9", "9", "masked"),
    ("c10", "10", "10"),
    ("c11", "11", "11"),
    ("c100000", "100000", "100000"),
    ("cmax", "999999999", "999999999"),
)
# name, R expression, expected text (mask_below 10, base 5: rounded half up, never below 10)
ROUNDED_COUNTS: tuple[tuple[str, str, str], ...] = (
    ("r0", "0", "0"),
    ("r3", "3", "masked"),
    ("r9", "9", "masked"),
    ("r10", "10", "10"),
    ("r12", "12", "10"),
    ("r13", "13", "15"),
    ("r17", "17", "15"),
    ("r100003", "100003", "100005"),
    ("rint", "12L", "10"),
)
LABELS: tuple[tuple[str, str], ...] = (
    ("Linear model", "Linear model"),
    ("a", "a"),
    ("x_1.2:3-4", "x_1.2:3-4"),
    ("A" * 64, "A" * 64),
)


def rules(digits: int, count_base: int = 1) -> ExportRules:
    return ExportRules(
        max_lines=2000,
        estimate_digits=digits,
        n_base=N_BASE,
        count_base=count_base,
        count_mask_below=COUNT_MASK_BELOW,
    )


def run_r(rscript: str, script: Path, out: Path, digits: int) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [rscript, "--vanilla", str(script), str(WRITER), str(out), str(digits)],
        capture_output=True,
        check=False,
        timeout=120,
    )


def driver(body: str) -> str:
    return (
        "args <- commandArgs(trailingOnly = TRUE)\n"
        "source(args[1])\n"
        "out <- args[2]\n"
        "digits <- as.integer(args[3])\n"
        f"N_BASE <- {N_BASE}\n"
        f"COUNT_MASK_BELOW <- {COUNT_MASK_BELOW}\n"
        f"COUNT_BASE <- {COUNT_BASE}\n" + body
    )


def r_string(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def full_driver() -> str:
    cells = []
    for name, expr, _ in ESTIMATES:
        cells.append(
            f'airlock_cell("est", "{name}", "v", "estimate", airlock_estimate({expr}, digits))'
        )
    for name, expr, _ in WHOLE:
        cells.append(f'airlock_cell("whole", "{name}", "v", "n", {expr})')
    for name, expr, _ in COUNTS:
        cells.append(
            f'airlock_cell("cnt", "{name}", "v", "count", '
            f"airlock_count({expr}, COUNT_MASK_BELOW, 1))"
        )
    for index, (text, _) in enumerate(LABELS):
        cells.append(
            f'airlock_cell("lab", "l{index}", "v", "label", airlock_label({r_string(text)}))'
        )
    return driver("cells <- list(\n  " + ",\n  ".join(cells) + "\n)\nairlock_write(cells, out)\n")


@pytest.fixture(scope="module")
def export_for(
    rscript: str, tmp_path_factory: pytest.TempPathFactory
) -> Callable[[int], tuple[bytes, tuple[Cell, ...]]]:
    """Run R once per number of digits; return the bytes and the cells the gate accepted."""
    cache: dict[int, tuple[bytes, tuple[Cell, ...]]] = {}

    def make(digits: int) -> tuple[bytes, tuple[Cell, ...]]:
        if digits not in cache:
            folder = tmp_path_factory.mktemp(f"r{digits}")
            script, out = folder / "driver.R", folder / "export.tsv"
            script.write_text(full_driver(), encoding="ascii", newline="\n")
            done = run_r(rscript, script, out, digits)
            assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
            data = out.read_bytes()
            cells, findings = parse_export(data, rules(digits))
            assert findings == ()
            cache[digits] = (data, cells)
        return cache[digits]

    return make


def value_of(cells: tuple[Cell, ...], table: str, row: str) -> str:
    return next(c.value for c in cells if c.table == table and c.row == row)


def rounded_counts_driver() -> str:
    cells = [
        f'airlock_cell("rc", "{name}", "v", "count", '
        f"airlock_count({expr}, COUNT_MASK_BELOW, COUNT_BASE))"
        for name, expr, _ in ROUNDED_COUNTS
    ]
    return driver("cells <- list(\n  " + ",\n  ".join(cells) + "\n)\nairlock_write(cells, out)\n")


def test_rounded_counts_pass_the_gate_with_count_base(rscript: str, tmp_path: Path) -> None:
    script, out = tmp_path / "driver.R", tmp_path / "export.tsv"
    script.write_text(rounded_counts_driver(), encoding="ascii", newline="\n")
    done = run_r(rscript, script, out, 4)
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    data = out.read_bytes()
    cells, findings = parse_export(data, rules(4, COUNT_BASE))
    assert findings == ()
    for name, _expr, expected in ROUNDED_COUNTS:
        assert value_of(cells, "rc", name) == expected, name
    # Control: the check above means something only if the gate refuses a count that is not a
    # multiple of the base.
    _, refused = parse_export(data.replace(b"\t15\n", b"\t13\n"), rules(4, COUNT_BASE))
    assert refused


@pytest.mark.parametrize("digits", range(1, 9))
def test_gate_accepts_ordinary_and_hostile_numbers(
    export_for: Callable[[int], tuple[bytes, tuple[Cell, ...]]], digits: int
) -> None:
    _, cells = export_for(digits)
    assert len(cells) == len(ESTIMATES) + len(WHOLE) + len(COUNTS) + len(LABELS)


@pytest.mark.parametrize("digits", range(1, 9))
def test_estimates_read_back_to_the_stated_digits(
    export_for: Callable[[int], tuple[bytes, tuple[Cell, ...]]], digits: int
) -> None:
    _, cells = export_for(digits)
    for name, _expr, number in ESTIMATES:
        written = value_of(cells, "est", name)
        if number is None:
            assert written == "NA"
            continue
        if number == 0:
            assert float(written) == 0
            assert "-" not in written
            continue
        exact = Decimal(number)
        parsed = Decimal(written)
        unit = Decimal(1).scaleb(parsed.adjusted() - digits + 1)
        assert abs(parsed - exact) <= unit / 2, name
        assert float(written) == pytest.approx(number, rel=10 ** (1 - digits))


def test_round_up_to_next_power_of_ten(
    export_for: Callable[[int], tuple[bytes, tuple[Cell, ...]]],
) -> None:
    _, cells = export_for(4)
    assert value_of(cells, "est", "roundup") == "1.000e+01"
    assert value_of(cells, "est", "zero") == "0.000e+00"
    assert value_of(cells, "est", "negzero") == "0.000e+00"
    assert value_of(cells, "est", "tiny") == "1.000e-99"
    assert value_of(cells, "est", "huge") == "1.500e+99"


def test_whole_numbers_have_the_one_spelling(
    export_for: Callable[[int], tuple[bytes, tuple[Cell, ...]]],
) -> None:
    _, cells = export_for(4)
    for name, _expr, expected in WHOLE:
        assert value_of(cells, "whole", name) == expected


def test_counts_are_masked_below_the_threshold(
    export_for: Callable[[int], tuple[bytes, tuple[Cell, ...]]],
) -> None:
    _, cells = export_for(4)
    for name, _expr, expected in COUNTS:
        assert value_of(cells, "cnt", name) == expected


def test_labels_are_written_as_given(
    export_for: Callable[[int], tuple[bytes, tuple[Cell, ...]]],
) -> None:
    _, cells = export_for(4)
    for index, (text, _) in enumerate(LABELS):
        assert value_of(cells, "lab", f"l{index}") == text


@pytest.mark.parametrize("digits", [1, 4])
def test_bytes_have_lf_only_and_ascii(
    export_for: Callable[[int], tuple[bytes, tuple[Cell, ...]]], digits: int
) -> None:
    data, _ = export_for(digits)
    assert b"\r" not in data
    assert data.endswith(b"\n")
    assert data.startswith(b"table\trow\tcolumn\tkind\tvalue\n")
    data.decode("ascii")


def test_the_gate_would_refuse_crlf(
    export_for: Callable[[int], tuple[bytes, tuple[Cell, ...]]],
) -> None:
    """Control: the check on CR above means something only if the gate refuses CR."""
    data, _ = export_for(4)
    _, findings = parse_export(data.replace(b"\n", b"\r\n"), rules(4))
    assert findings


ERRORS: tuple[tuple[str, str], ...] = (
    ("nan", "airlock_estimate(NaN, 4)"),
    ("inf", "airlock_estimate(Inf, 4)"),
    ("neg_inf", "airlock_estimate(-Inf, 4)"),
    ("tiny_exponent", "airlock_estimate(1e-120, 4)"),
    ("huge_exponent", "airlock_estimate(1e120, 4)"),
    ("denormal", "airlock_estimate(5e-324, 4)"),
    ("rounds_to_e100", "airlock_estimate(9.99999999e99, 4)"),
    ("text_number", 'airlock_estimate("1", 4)'),
    ("vector", "airlock_estimate(c(1, 2), 4)"),
    ("bad_digits", "airlock_estimate(1, 0)"),
    ("label_tab", 'airlock_label("a\\tb")'),
    ("label_newline", 'airlock_label("a\\nb")'),
    ("label_double_space", 'airlock_label("a  b")'),
    ("label_trailing_space", 'airlock_label("a ")'),
    ("label_leading_space", 'airlock_label(" a")'),
    ("label_empty", 'airlock_label("")'),
    ("label_na", "airlock_label(NA_character_)"),
    ("label_too_long", 'airlock_label(strrep("a", 65))'),
    ("label_non_ascii", 'airlock_label("caf\\u00e9")'),
    ("n_negative", "airlock_n(-10, 10, 10)"),
    ("n_nan", "airlock_n(NaN, 10, 10)"),
    ("n_na", "airlock_n(NA, 10, 10)"),
    ("n_ten_digits", "airlock_n(1e10, 10, 10)"),
    ("n_fraction", "airlock_n(2.5, 10, 10)"),
    ("n_half_fraction", "airlock_n(24.9, 10, 10)"),
    ("n_mask_not_multiple", "airlock_n(20, 10, 3)"),
    ("count_na", "airlock_count(NA, 10, 1)"),
    ("count_nan", "airlock_count(NaN, 10, 1)"),
    ("count_inf", "airlock_count(Inf, 10, 1)"),
    ("count_negative", "airlock_count(-1, 10, 1)"),
    ("count_fraction", "airlock_count(2.5, 10, 1)"),
    ("count_too_big", "airlock_count(1e9, 10, 1)"),
    ("count_rounds_too_big", "airlock_count(999999998, 10, 5)"),
    ("count_base_zero", "airlock_count(5, 10, 0)"),
    ("count_base_na", "airlock_count(5, 10, NA)"),
    ("count_mask_not_multiple", "airlock_count(20, 12, 5)"),
    ("count_vector", "airlock_count(c(1, 2), 10, 1)"),
    ("count_text", 'airlock_count("5", 10, 1)'),
    ("count_mask_zero", "airlock_count(5, 0, 1)"),
    ("count_mask_fraction", "airlock_count(5, 2.5, 1)"),
    ("count_mask_na", "airlock_count(5, NA, 1)"),
)


@pytest.mark.parametrize(("name", "expression"), ERRORS, ids=[name for name, _ in ERRORS])
def test_r_stops_and_writes_nothing(
    rscript: str, tmp_path: Path, name: str, expression: str
) -> None:
    body = (
        "value <- " + expression + "\n"
        'airlock_write(list(airlock_cell("t", "r", "c", "label", "ok")), out)\n'
    )
    script, out = tmp_path / "driver.R", tmp_path / "export.tsv"
    script.write_text(driver(body), encoding="ascii", newline="\n")
    done = run_r(rscript, script, out, 4)
    assert done.returncode != 0, name
    assert b"airlock:" in done.stderr, done.stderr.decode("utf-8", "replace")
    assert not out.exists()


def test_cell_refuses_a_value_with_a_tab_or_a_bad_name(rscript: str, tmp_path: Path) -> None:
    for call in (
        'airlock_cell("t", "r", "c", "label", "a\\tb")',
        'airlock_cell("t", "r c", "c", "label", "ok")',
        'airlock_cell("t", "r", "c", "count", "5")',
        'airlock_cell("t", "r", "c", "count", "masked")',
        'airlock_cell("t", "r", "c", "other", "5")',
    ):
        script, out = tmp_path / "driver.R", tmp_path / "export.tsv"
        script.write_text(driver(f"{call}\n"), encoding="ascii", newline="\n")
        done = run_r(rscript, script, out, 4)
        assert done.returncode != 0, call
        assert not out.exists()


def test_write_refuses_duplicate_cells_and_no_cells(rscript: str, tmp_path: Path) -> None:
    cell = 'airlock_cell("t", "r", "c", "label", "ok")'
    for body in (f"airlock_write(list({cell}, {cell}), out)\n", "airlock_write(list(), out)\n"):
        script, out = tmp_path / "driver.R", tmp_path / "export.tsv"
        script.write_text(driver(body), encoding="ascii", newline="\n")
        done = run_r(rscript, script, out, 4)
        assert done.returncode != 0
        assert not out.exists()


def test_write_takes_linear_time_for_many_cells(rscript: str, tmp_path: Path) -> None:
    """100000 cells: the earlier quadratic writer took about two minutes, a linear one seconds."""
    body = (
        "cells <- lapply(seq_len(100000), function(i) "
        'airlock_cell("t", paste0("r", i), "c", "n", airlock_n(i, COUNT_MASK_BELOW, N_BASE)))\n'
        "airlock_write(cells, out)\n"
    )
    script, out = tmp_path / "driver.R", tmp_path / "export.tsv"
    script.write_text(driver(body), encoding="ascii", newline="\n")
    done = subprocess.run(
        [rscript, "--vanilla", str(script), str(WRITER), str(out), "4"],
        capture_output=True,
        check=False,
        timeout=45,
    )
    assert done.returncode == 0, done.stderr.decode("utf-8", "replace")
    assert out.read_bytes().count(b"\n") == 100001
