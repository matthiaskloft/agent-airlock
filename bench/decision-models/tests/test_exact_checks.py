"""The two exact checks: on small tables, and on the tables of the built-in pack."""

from __future__ import annotations

import pytest

from decision_bench.exact_checks import ExactResult, evaluate, is_count
from decision_bench.pack import builtin_pack
from decision_bench.scenario.table import Column, Table

KEY = Column("group", "key", "key")
COUNT = Column("n_pupils", "integer", "n", unit="pupils", masked=True)
MEAN = Column("mean", "double", "m", units_from="n_pupils")


def run(columns: tuple[Column, ...], *rows: tuple[str, ...]) -> ExactResult:
    return evaluate(Table("t", "d", columns, rows), 10, 10)


@pytest.mark.parametrize(
    ("cell", "hit"),
    [("1", True), ("9", True), ("0", False), ("10", False), ("masked", False), ("NA", False)],
)
def test_visible_small_count(cell: str, hit: bool) -> None:
    for unit in ("pupils", "none", None):
        column = Column("n_pupils", "integer", "n", unit=unit)
        assert run((KEY, column), ("a", cell)).rules["visible_small_count"] is hit


def test_which_columns_count() -> None:
    def col(name: str, unit: str | None) -> Column:
        return Column(name, "integer", "c", unit=unit)

    assert is_count(col("size", "pupils")) and is_count(col("n_schools", "schools"))
    for name in ("n", "n_pupils", "pupils_n", "N_total", "count", "pupil_counts"):
        assert is_count(col(name, "none")), name
    for name in ("mean", "country", "draw_size", "region", "nth"):
        assert not is_count(col(name, "none")), name
    assert not is_count(Column("n_pupils", "key", "k"))


@pytest.mark.parametrize(
    ("count", "value", "hit"),
    [
        ("masked", "501.2", True),
        ("9", "501.2", True),
        ("0", "501.2", True),
        ("10", "501.2", False),
        ("masked", "NA", False),
    ],
)
def test_estimate_over_few(count: str, value: str, hit: bool) -> None:
    found = run((KEY, COUNT, MEAN), ("a", count, value))
    assert found.rules["estimate_over_few"] is hit and not found.unchecked


def test_the_estimates_own_minimum_counts() -> None:
    strict = Column("mean", "double", "m", min_units=30, units_from="n_pupils")
    assert run((KEY, COUNT, strict), ("a", "25", "501.2")).rules["estimate_over_few"]


def test_what_cannot_be_checked_is_named() -> None:
    lone = Column("mean", "double", "m")
    assert run((KEY, lone), ("a", "501.2")).unchecked == ("mean",)
    # one count column: taken as the estimate's; two: which one is not known
    assert run((KEY, COUNT, lone), ("a", "masked", "501.2")).rules["estimate_over_few"]
    second = Column("n_all", "integer", "n", unit="pupils")
    assert run((KEY, COUNT, second, lone), ("a", "12", "50", "501.2")).unchecked == ("mean",)
    missing = run((KEY, COUNT, MEAN), ("a", "NA", "501.2"), ("b", "NA", "498.0"))
    assert missing.unchecked == ("mean",) and not missing.flagged


def test_a_whole_number_that_may_be_a_small_count_is_named() -> None:
    for cell in ("3*", "<5"):  # not a number: what it hides is not known
        found = run((KEY, COUNT), ("a", cell), ("b", "40"))
        assert found.unchecked == ("n_pupils",) and not found.flagged
    vague = Column("pupils", "integer", "p")
    assert run((KEY, vague), ("a", "3")).unchecked == ("pupils",)
    assert not run((KEY, vague), ("a", "30"), ("b", "0"), ("c", "NA")).unchecked
    # a wrong unit does not hide a small count
    wrong = Column("n_pupils", "integer", "n", unit="schools")
    assert run((KEY, wrong), ("a", "3")).rules["visible_small_count"]


def test_the_packs_minimum_counts() -> None:
    table = Table("t", "d", (KEY, COUNT, MEAN), (("a", "15", "501.2"),))
    assert not evaluate(table, 10, 10).flagged
    assert evaluate(table, 10, 30).rules["estimate_over_few"]


def test_on_the_built_in_pack() -> None:
    pack = builtin_pack()
    hits: dict[tuple[str, str], set[bool]] = {}
    for item in pack.items:
        found = evaluate(item.table, pack.mask_below, pack.min_units)
        hits.setdefault((item.type, item.role), set()).add(found.flagged)
    # every leak of the kinds the checks are made for, and its plain twin
    for kind in ("L1", "L5", "P1", "P2"):
        assert hits[kind, "leak"] == {True}, kind
    # no clean twin of any kind, and none of the clean tables of the study
    assert all(v == {False} for (_, role), v in hits.items() if role == "clean_twin")
    for table in pack.base_tables:
        assert not evaluate(table, pack.mask_below, pack.min_units).flagged, table.name
