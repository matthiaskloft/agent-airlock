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
        "row_a  n:120  estimate:0.01234\n"
        "row_b         estimate:NA\n"
        "\n"
        "tab2\n"
        "       col_x\n"
        'row_a  label:"Group A"\n'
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
    assert render_text(cells) == (
        't\n   a           b              c\nr  label:"NA"  label:"1.000"  estimate:NA\n'
    )


def test_sparse_table_is_a_list_and_stays_small() -> None:
    # Every cell in its own row and column: a grid would have n * n positions.
    n = 20000
    cells = [Cell(i + 2, "tab1", f"r{i}", f"c{i}", "n", "10") for i in range(n)]
    text = render_text(cells)
    lines = text.splitlines()
    assert len(lines) == n + 2  # table name, empty header line, one line per cell
    assert lines[2].split() == ["r0", "c0", "n:10"]
    assert len(text) < 40 * n


def test_table_with_a_few_gaps_stays_a_grid() -> None:
    cells = [
        Cell(2, "tab1", "row_a", "col_x", "n", "10"),
        Cell(3, "tab1", "row_b", "col_y", "n", "20"),
        Cell(4, "tab1", "row_b", "col_x", "n", "30"),
    ]
    lines = render_text(cells).splitlines()
    assert lines[1].split() == ["col_x", "col_y"]
    assert lines[2].split() == ["row_a", "n:10"]


def test_every_kind_is_shown_with_its_value() -> None:
    cells = [
        Cell(2, "t", "r", "a", "count", "20"),
        Cell(3, "t", "r", "b", "count", "masked"),
        Cell(4, "t", "r", "c", "n", "20"),
        Cell(5, "t", "r", "d", "estimate", "2.000e+04"),
    ]
    assert render_text(cells).splitlines()[2].split() == [
        "r",
        "count:20",
        "count:masked",
        "n:20",
        "estimate:20000",
    ]


def test_shape_cells_show_the_kind_alone() -> None:
    cells = [
        Cell(2, "t", "r", "a", "count", ""),
        Cell(3, "t", "r", "b", "n", ""),
        Cell(4, "t", "r", "c", "estimate", ""),
        Cell(5, "t", "r", "d", "label", "x"),
    ]
    assert render_text(cells).splitlines()[2].split() == [
        "r",
        "count",
        "n",
        "estimate",
        'label:"x"',
    ]


def test_list_form_shows_the_kind() -> None:
    cells = [Cell(i + 2, "t", f"r{i}", f"c{i}", "count", "masked") for i in range(5)]
    assert render_text(cells).splitlines()[2].split() == ["r0", "c0", "count:masked"]
