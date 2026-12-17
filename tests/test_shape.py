import hashlib
from dataclasses import replace

import pytest

from agent_airlock.config import ExportRules
from agent_airlock.export import Cell, parse_export
from agent_airlock.shape import compare, parse_shape, shape_bytes, shape_hash

EXPORT = (
    b"table\trow\tcolumn\tkind\tvalue\n"
    b"tab1\trow_a\tcol_x\tn\t120\n"
    b"tab1\trow_a\tcol_y\testimate\t1.234e-02\n"
    b"tab1\trow_b\tcol_x\tlabel\tGroup A\n"
    b"tab2\trow_a\tcol_x\tcount\t250\n"
)
SHAPE = (
    b"table\trow\tcolumn\tkind\tvalue\n"
    b"tab1\trow_a\tcol_x\tn\t\n"
    b"tab1\trow_a\tcol_y\testimate\t\n"
    b"tab1\trow_b\tcol_x\tlabel\tGroup A\n"
    b"tab2\trow_a\tcol_x\tcount\t\n"
)


def cells() -> tuple[Cell, ...]:
    parsed, findings = parse_export(
        EXPORT,
        ExportRules(
            max_lines=2000, estimate_digits=4, n_base=10, count_base=1, count_mask_below=10
        ),
    )
    assert findings == ()
    return parsed


def test_shape_bytes_canonical() -> None:
    assert shape_bytes(cells()) == SHAPE
    assert shape_hash(cells()) == hashlib.sha256(SHAPE).hexdigest()
    assert shape_hash(cells()) == shape_hash(list(cells()))


def test_round_trip() -> None:
    shape, findings = parse_shape(shape_bytes(cells()))
    assert findings == ()
    assert shape_bytes(shape) == SHAPE
    assert compare(cells(), shape) == ()


def test_compare_same() -> None:
    assert compare(cells(), cells()) == ()


@pytest.mark.parametrize(
    ("index", "field", "value", "code"),
    [
        (0, "table", "tab9", "shape_cell"),
        (0, "row", "row_z", "shape_cell"),
        (1, "column", "col_z", "shape_cell"),
        (3, "kind", "n", "shape_cell"),
        (2, "value", "Group B", "shape_label"),
    ],
)
def test_single_change_found(index: int, field: str, value: str, code: str) -> None:
    changed = list(cells())
    changed[index] = replace(changed[index], **{field: value})
    found = compare(changed, cells())
    assert [(f.line, f.code, f.field) for f in found] == [
        (changed[index].line, code, "value" if code == "shape_label" else field)
    ]


def test_value_change_of_number_not_a_shape_change() -> None:
    changed = list(cells())
    changed[0] = replace(changed[0], value="990")
    assert compare(changed, cells()) == ()


def test_length() -> None:
    found = compare(cells()[:-1], cells())
    assert [(f.line, f.code) for f in found] == [(0, "shape_length")]
    assert compare([], cells())[0].code == "shape_length"


def test_first_differing_field_named() -> None:
    changed = list(cells())
    changed[0] = replace(changed[0], row="row_z", kind="label")
    assert [f.field for f in compare(changed, cells())] == ["row"]


@pytest.mark.parametrize(
    "data",
    [
        SHAPE.replace(b"\tn\t\n", b"\tn\t120\n"),
        SHAPE.replace(b"\tn\t\n", b"\tn\t \n"),
        SHAPE.replace(b"Group A", b""),
        SHAPE.replace(b"Group A", b"Group A "),
    ],
)
def test_parse_shape_bad_value(data: bytes) -> None:
    shape, findings = parse_shape(data)
    assert shape == ()
    assert [f.code for f in findings] == ["bad_value"]


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"", "no_data"),
        (SHAPE[:-1], "no_final_newline"),
        (SHAPE.replace(b"\n", b"\r\n", 1), "bad_byte"),
        (SHAPE + SHAPE.splitlines(keepends=True)[1], "duplicate_cell"),
        (b"\xef\xbb\xbf" + SHAPE, "bad_byte"),
    ],
)
def test_parse_shape_byte_rules(data: bytes, code: str) -> None:
    shape, findings = parse_shape(data)
    assert shape == ()
    assert code in [f.code for f in findings]


def test_shape_bytes_refuses_bad_cell() -> None:
    with pytest.raises(ValueError):
        shape_bytes([Cell(2, "t\tx", "r", "c", "n", "")])
    with pytest.raises(ValueError):
        shape_bytes([Cell(2, "t", "r", "c", "other", "")])
    with pytest.raises(ValueError):
        shape_bytes([Cell(2, "t", "r", "c", "label", "a\nb")])
