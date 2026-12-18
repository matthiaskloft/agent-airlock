import re
from dataclasses import replace

import pytest

from agent_airlock import rules
from agent_airlock.config import ExportRules
from agent_airlock.export import FINDING_CODES, Cell, Finding, parse_export

RULES = ExportRules(max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10)
HEADER = b"table\trow\tcolumn\tkind\tvalue\n"


@pytest.fixture
def counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand-in for the maintainer's count rule: 0 or a whole number >= mask_below."""

    def fake(value: str, mask_below: int, base: int) -> bool:
        return re.fullmatch("0|[1-9][0-9]{0,8}", value) is not None and (
            value == "0" or int(value) >= mask_below
        )

    monkeypatch.setattr(rules, "count_allowed", fake)


def line(*fields: str) -> bytes:
    return "\t".join(fields).encode() + b"\n"


def codes(data: bytes, export_rules: ExportRules = RULES) -> list[tuple[int, str, str]]:
    cells, findings = parse_export(data, export_rules)
    if findings:
        assert cells == ()
    return [(f.line, f.code, f.field) for f in findings]


VALID = (
    HEADER
    + line("tab1", "row_a", "col_x", "n", "120")
    + line("tab1", "row_a", "col_y", "estimate", "1.234e-02")
    + line("tab1", "row_b", "col_x", "label", "Group A")
    + line("tab2", "row_a", "col_x", "n", "180")
    + line("tab2", "row_a", "col_y", "estimate", "NA")
)


def test_valid() -> None:
    cells, findings = parse_export(VALID, RULES)
    assert findings == ()
    assert cells[0] == Cell(2, "tab1", "row_a", "col_x", "n", "120")
    assert [c.line for c in cells] == [2, 3, 4, 5, 6]


def test_count_with_patched_rule(counts: None) -> None:
    data = HEADER + line("t", "r", "c1", "count", "0") + line("t", "r", "c2", "count", "12")
    assert codes(data) == []
    assert codes(HEADER + line("t", "r", "c", "count", "5")) == [(2, "bad_value", "value")]


def test_count_with_the_real_rule() -> None:
    ok = HEADER + line("t", "r", "c1", "count", "masked") + line("t", "r", "c2", "count", "50")
    assert codes(ok) == []
    assert codes(HEADER + line("t", "r", "c", "count", "7")) == [(2, "bad_value", "value")]


def test_count_base_from_the_rules() -> None:
    by_five = replace(RULES, count_base=5)
    ok = HEADER + line("t", "r", "a", "count", "15") + line("t", "r", "b", "count", "0")
    assert codes(ok, by_five) == []
    assert codes(HEADER + line("t", "r", "c", "count", "12"), by_five) == [
        (2, "bad_value", "value")
    ]
    assert codes(HEADER + line("t", "r", "c", "count", "12")) == []


def test_seconds_is_not_a_kind() -> None:
    assert codes(HEADER + line("t", "r", "c", "seconds", "180")) == [(2, "bad_kind", "kind")]


def test_finding_codes_fixed() -> None:
    _cells, findings = parse_export(b"\x00", RULES)
    assert all(f.code in FINDING_CODES for f in findings)


def test_empty_file() -> None:
    assert codes(b"") == [(0, "no_data", "")]


def test_header_only() -> None:
    assert codes(HEADER) == [(0, "no_data", "")]


def test_no_final_newline() -> None:
    assert codes(VALID[:-1]) == [(0, "no_final_newline", "")]


@pytest.mark.parametrize(
    "header",
    [
        b"table\trow\tcolumn\tkind\tvalue \n",
        b"Table\trow\tcolumn\tkind\tvalue\n",
        b"table\trow\tcolumn\tkind\n",
        b"table row column kind value\n",
        b"table\trow\tcolumn\tkind\tvalue\textra\n",
        b"\ttable\trow\tcolumn\tkind\tvalue\n",
    ],
)
def test_bad_header(header: bytes) -> None:
    assert codes(header + line("t", "r", "c", "n", "10")) == [(1, "bad_header", "")]


@pytest.mark.parametrize(
    "data",
    [
        b"\xef\xbb\xbf" + VALID,
        VALID.replace(b"\n", b"\r\n", 1),
        VALID.replace(b"col_y", b"col\x00y", 1),
        VALID.replace(b"Group A", "Gruppe ä".encode(), 1),
        VALID.replace(b"120", "١٢٠".encode(), 1),
        VALID.replace(b"Group A", b"Group\x7fA", 1),
        VALID.replace(b"Group A", b"Group\x0bA", 1),
    ],
)
def test_bad_byte(data: bytes) -> None:
    found = codes(data)
    assert found and found[0][1] == "bad_byte"
    assert all(code == "bad_byte" for _, code, _ in found)


def test_empty_line() -> None:
    assert codes(VALID + b"\n") == [(7, "empty_line", "")]
    assert codes(HEADER + b"\n" + line("t", "r", "c", "n", "10")) == [(2, "empty_line", "")]


def test_line_too_long() -> None:
    long_label = line("t", "r", "c", "label", "a" * 64)
    assert codes(HEADER + long_label) == []
    over = ("x" * 64 + "\t") * 4 + "y" * 41
    assert len(over) == 301
    assert codes(HEADER + over.encode() + b"\n") == [(2, "line_too_long", "")]


def test_too_many_lines() -> None:
    small = replace(RULES, max_lines=2)
    two = HEADER + line("t", "r", "a", "n", "10") + line("t", "r", "b", "n", "10")
    assert codes(two, small) == []
    three = two + line("t", "r", "c", "n", "10")
    assert codes(three, small) == [(0, "too_many_lines", "")]


@pytest.mark.parametrize(
    "fields",
    [
        b"t\tr\tc\tn",
        b"t\tr\tc\tn\t10\textra",
        b"t\tr\tc\tn\t10\t",
        b"t\tr\tc\t\tn\t10",
        b"t\tr\tc\tlabel\ta\tb",
    ],
)
def test_field_count(fields: bytes) -> None:
    assert codes(HEADER + fields + b"\n") == [(2, "field_count", "")]


@pytest.mark.parametrize(
    ("fields", "field"),
    [
        (("", "r", "c"), "table"),
        ((" t", "r", "c"), "table"),
        (("t", "r ", "c"), "row"),
        (("t", "r", "_c"), "column"),
        (("t", "r", "c" * 65), "column"),
        (("t", "r", "c:d"), "column"),
    ],
)
def test_bad_name(fields: tuple[str, str, str], field: str) -> None:
    assert codes(HEADER + line(*fields, "n", "10")) == [(2, "bad_name", field)]


@pytest.mark.parametrize("kind", ["N", "", "count ", "number", "estimates"])
def test_bad_kind(kind: str) -> None:
    assert codes(HEADER + line("t", "r", "c", kind, "10")) == [(2, "bad_kind", "kind")]


def test_duplicate_cell() -> None:
    data = HEADER + line("t", "r", "c", "n", "10") + line("t", "r", "c", "n", "20")
    assert codes(data) == [(3, "duplicate_cell", "")]
    other_kind = HEADER + line("t", "r", "c", "n", "10") + line("t", "r", "c", "label", "x")
    assert codes(other_kind) == [(3, "duplicate_cell", "")]


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("n", "+10"),
        ("n", "010"),
        ("n", "1_0"),
        ("n", "1e5"),
        ("n", "15"),
        ("n", ""),
        ("n", "10 "),
        ("n", " 10"),
        ("n", "-10"),
        ("n", "1000000000"),
        ("estimate", "-0.000e+00"),
        ("estimate", "1.2340e-02"),
        ("estimate", "1.234E-02"),
        ("estimate", "1.234e-2"),
        ("estimate", "1.234e-00"),
        ("estimate", "nan"),
        ("estimate", "inf"),
        ("estimate", "NA "),
        ("estimate", ""),
        ("estimate", "1.23e-02"),
        ("label", ""),
        ("label", "a "),
        ("label", " a"),
        ("label", "a/b"),
    ],
)
def test_bad_value(kind: str, value: str) -> None:
    assert codes(HEADER + line("t", "r", "c", kind, value)) == [(2, "bad_value", "value")]


@pytest.mark.parametrize(
    ("digits", "good", "bad"),
    [
        (1, "5e+00", "5.0e+00"),
        (2, "5.0e+00", "5e+00"),
        (8, "5.0000000e+00", "5.000000e+00"),
    ],
)
def test_estimate_digits(digits: int, good: str, bad: str) -> None:
    export_rules = replace(RULES, estimate_digits=digits)
    assert codes(HEADER + line("t", "r", "c", "estimate", good), export_rules) == []
    assert codes(HEADER + line("t", "r", "c", "estimate", bad), export_rules) == [
        (2, "bad_value", "value")
    ]


def test_n_base() -> None:
    export_rules = replace(RULES, n_base=5)
    assert codes(HEADER + line("t", "r", "c", "n", "15"), export_rules) == []


def test_small_n_must_be_masked() -> None:
    export_rules = replace(RULES, n_base=1)
    assert codes(HEADER + line("t", "r", "c", "n", "7"), export_rules) == [
        (2, "bad_value", "value")
    ]
    assert codes(HEADER + line("t", "r", "c", "n", "masked"), export_rules) == []


def test_findings_in_line_order_and_no_echo() -> None:
    data = (
        HEADER
        + line("t", "r", "c", "n", "SECRET1")
        + b"\n"
        + line("t", "r", "SECRET2/", "n", "10")
        + "t\tr\tc2\tlabel\tSECRET3ä\n".encode()
    )
    cells, findings = parse_export(data, RULES)
    assert cells == ()
    assert [f.line for f in findings] == [2, 3, 4, 5]
    assert [f.code for f in findings] == ["bad_value", "empty_line", "bad_name", "bad_byte"]
    assert "SECRET" not in repr(findings)
    assert all(isinstance(f, Finding) for f in findings)


def test_whole_file_findings_first() -> None:
    data = HEADER + line("t", "r", "c", "n", "11")[:-1]
    assert codes(data) == [(0, "no_final_newline", ""), (2, "bad_value", "value")]


def test_too_large_before_splitting() -> None:
    small = replace(RULES, max_lines=2)
    limit = (2 + 1) * 301
    assert codes(HEADER + line("t", "r", "a", "n", "10"), small) == []
    data = HEADER + b"\n" * (limit - len(HEADER) + 1)
    assert len(data) == limit + 1
    assert codes(data, small) == [(0, "too_large", "")]
    at_limit = HEADER + b"\n" * (limit - len(HEADER))
    assert "too_large" not in {c for _, c, _ in codes(at_limit, small)}


def test_shape_too_large() -> None:
    from agent_airlock import shape

    assert shape.MAX_SHAPE_BYTES == (shape.MAX_SHAPE_LINES + 1) * 301
    data = HEADER + b"x" * (shape.MAX_SHAPE_BYTES - len(HEADER) + 1)
    assert shape.parse_shape(data)[1][0].code == "too_large"


def test_a_flood_of_empty_lines_gives_one_finding() -> None:
    cells, findings = parse_export(b"\n" * 500_000, replace(RULES, max_lines=100_000))
    assert cells == ()
    assert [(f.line, f.code) for f in findings] == [(0, "too_many_lines")]
