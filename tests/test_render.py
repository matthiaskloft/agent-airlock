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


def test_sparse_table_is_a_list_and_stays_small() -> None:
    # Every cell in its own row and column: a grid would have n * n positions.
    n = 20000
    cells = [Cell(i + 2, "tab1", f"r{i}", f"c{i}", "n", "10") for i in range(n)]
    text = render_text(cells)
    lines = text.splitlines()
    assert len(lines) == n + 2  # table name, empty header line, one line per cell
    assert lines[2].split() == ["r0", "c0", "10"]
    assert len(text) < 40 * n


def test_table_with_a_few_gaps_stays_a_grid() -> None:
    cells = [
        Cell(2, "tab1", "row_a", "col_x", "n", "10"),
        Cell(3, "tab1", "row_b", "col_y", "n", "20"),
        Cell(4, "tab1", "row_b", "col_x", "n", "30"),
    ]
    lines = render_text(cells).splitlines()
    assert lines[1].split() == ["col_x", "col_y"]
    assert lines[2].split() == ["row_a", "10"]
