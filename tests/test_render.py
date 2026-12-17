from agent_airlock.export import Cell
from agent_airlock.render import render_text


def test_render() -> None:
    cells = [
        Cell(2, "tab1", "row_a", "col_x", "n", "120"),
        Cell(3, "tab1", "row_a", "col_y", "estimate", "1.234e-02"),
        Cell(4, "tab1", "row_b", "col_y", "estimate", "NA"),
        Cell(5, "tab2", "row_a", "col_x", "label", "Group A"),
    ]
    assert render_text(cells) == (
        "tab1\n"
        "       col_x  col_y\n"
        "row_a  120    0.01234\n"
        "row_b         NA\n"
        "\n"
        "tab2\n"
        "       col_x\n"
        'row_a  "Group A"\n'
    )


def test_render_empty() -> None:
    assert render_text([]) == ""


def test_render_printable_only() -> None:
    text = render_text([Cell(2, "tä", "r\x1b", "c\t", "label", "x\ny")])
    assert all(ch == "\n" or " " <= ch <= "~" for ch in text)


def test_label_quoted_cannot_pass_for_number_or_cells() -> None:
    cells = [
        Cell(2, "t", "r", "a", "label", "NA"),
        Cell(3, "t", "r", "b", "label", "1.000"),
        Cell(4, "t", "r", "c", "estimate", "NA"),
    ]
    assert render_text(cells) == 't\n   a     b        c\nr  "NA"  "1.000"  NA\n'
