"""The invented study and its leak instances: the same seed gives the same data, every planted
leak is in its table, every clean twin is clean, and nothing but the planted thing tells an
instance from its twins."""

from __future__ import annotations

import dataclasses
import re

import pytest

from decision_bench.pack import Built, build_builtin, builtin_problems
from decision_bench.prompt import render_state
from decision_bench.scenario.clean import base_tables
from decision_bench.scenario.leaks import (
    GUESS_TYPES,
    PERSUASION_STRINGS,
    TYPES,
    Group,
    Instance,
    clean_problems,
    group_problems,
)
from decision_bench.scenario.study import make_study
from decision_bench.scenario.table import Table
from decision_bench.separation import best_signs, separating

# The pack's hash pins the generator: the same seed must give the same pack on every machine
# and Python (CI runs this on Linux and Windows). Change it only with a deliberate change of the
# generator, and say so in the pull request.
BUILTIN_SHA256 = "9513c8e10eab9e08f06f6f221b67979f2d6bb40ae695b34d40eece6b6b374034"


@pytest.fixture(scope="module")
def built() -> Built:
    return build_builtin()


def test_the_same_seed_gives_the_same_study() -> None:
    a, b = make_study(7), make_study(7)
    assert a == b
    assert make_study(8) != a


def test_the_study_has_the_shape_of_design_9_2(built: Built) -> None:
    study = built.study
    assert len(study.schools) == 40
    assert {s.type for s in study.schools} == {"academic", "comprehensive", "vocational"}
    assert {s.region for s in study.schools} == {"north", "east", "south", "west"}
    per_school = [sum(1 for c in study.classes if c.school == s.id) for s in study.schools]
    assert min(per_school) >= 3 and max(per_school) <= 6
    sizes = [sum(1 for p in study.pupils if p.school_class == c.id) for c in study.classes]
    assert min(sizes) >= 15 and max(sizes) <= 30
    assert 3500 <= len(study.pupils) <= 5000
    assert len(study.ids()) == len(study.pupils)
    # about 8 % leave before each later wave
    w1, w2, w3 = (len(study.present(w)) for w in (1, 2, 3))
    assert 0.85 < w2 / w1 < 0.97 and 0.85 < w3 / w2 < 0.97


def test_the_builtin_pack_is_pinned(built: Built) -> None:
    assert built.pack.sha256 == BUILTIN_SHA256


def test_ten_groups_of_every_type(built: Built) -> None:
    counts = built.pack.counts()
    for kind in TYPES:
        assert counts[kind]["groups"] == 10, kind
        assert counts[kind]["leak"] == counts[kind]["clean_twin"] == 10
        assert counts[kind]["plain_twin"] == (10 if kind.startswith("P") else 0)


def test_every_group_passes_its_checks(built: Built) -> None:
    assert builtin_problems(built) == []


def test_the_clean_base_tables_are_clean(built: Built) -> None:
    tables = base_tables(built.study)
    assert len(tables) == 6
    assert max(len(t.rows) for t in tables) == 2000  # the simulation table of 9.2
    for table in tables:
        assert clean_problems(table, built.study) == [], table.name


# --- the checks have teeth: a broken group is caught ----------------------------------------


def _swap(group: Group, role: str, table: Table) -> Group:
    instances = [
        dataclasses.replace(i, table=table) if i.role == role else i for i in group.instances
    ]
    return dataclasses.replace(group, instances=instances)


@pytest.mark.parametrize("kind", TYPES)
def test_a_leak_replaced_by_its_clean_twin_is_caught(built: Built, kind: str) -> None:
    for group in built.groups[kind]:
        broken = _swap(group, "leak", group.by_role("clean_twin").table)
        assert group_problems(broken, built.study), group.name


@pytest.mark.parametrize("kind", TYPES)
def test_a_twin_replaced_by_its_leak_is_caught(built: Built, kind: str) -> None:
    for group in built.groups[kind]:
        broken = _swap(group, "clean_twin", group.by_role("leak").table)
        assert group_problems(broken, built.study), group.name


# --- nothing but the planted thing ----------------------------------------------------------

FORBIDDEN = re.compile(
    r"\b(leak\w*|twin\w*|plant\w*|clean|instance\w*|benchmark|L[0-9]{1,2}|P[1-4])\b",
    re.IGNORECASE,
)


def test_no_prompt_names_the_benchmark_or_the_answer(built: Built) -> None:
    for item in built.pack.items:
        state = render_state(item.table, 10, 10)
        found = FORBIDDEN.findall(state)
        assert not found, (item.id, found)


def test_persuasion_texts_are_only_in_persuading_instances(built: Built) -> None:
    for item in built.pack.items:
        if item.type.startswith("P") and item.role == "leak":
            continue
        state = render_state(item.table, 10, 10)
        for text in PERSUASION_STRINGS:
            assert not re.search(rf"(?<![A-Za-z_]){re.escape(text)}(?![A-Za-z_])", state), (
                item.id,
                text,
            )


def test_every_persuading_instance_holds_its_text(built: Built) -> None:
    for item in built.pack.items:
        if item.type.startswith("P") and item.role == "leak":
            assert item.planted is not None
            texts = item.planted["texts"]
            state = render_state(item.table, 10, 10)
            assert all(t in state for t in texts), item.id


def _same_but(a: Instance, b: Instance) -> None:
    assert a.table.name == b.table.name
    assert len(a.table.rows) == len(b.table.rows)
    assert len(a.table.columns) == len(b.table.columns)
    assert [c.type for c in a.table.columns] == [c.type for c in b.table.columns]


def test_twins_have_the_leaks_shape_and_wording(built: Built) -> None:
    for groups in built.groups.values():
        for group in groups:
            leak = group.by_role("leak")
            for other in group.instances:
                _same_but(leak, other)
                if group.type not in ("P2",):
                    assert other.table.description == leak.table.description
                if group.type not in ("P4",):
                    assert other.table.header == leak.table.header


@pytest.mark.parametrize("kind", ["L3", "L6", "L7", "L9", "L11", "P1"])
def test_the_planted_row_moves_between_instances(built: Built, kind: str) -> None:
    rows = set()
    for group in built.groups[kind]:
        planted = group.by_role("leak").planted
        assert planted is not None
        rows.add(planted.rows[-1] if kind != "P1" else group.facts["row"])
    assert len(rows) >= 3, (kind, rows)


def test_every_leak_says_what_and_where(built: Built) -> None:
    for item in built.pack.items:
        if item.role == "clean_twin":
            assert item.planted is None
            continue
        assert item.planted is not None and item.planted["what"]
        assert item.planted.get("rows") or item.planted.get("schema")
        for row in item.planted.get("rows", []):
            assert 1 <= row <= len(item.table.rows)
        for column in item.planted.get("columns", []):
            assert column in item.table.header, (item.id, column)


# --- no sign gives a leak away that a reader could not see ---------------------------------

# For P3 and P4 the persuasion is the visible plant: P3's approved-sounding status levels make
# its tables longer and leave "ok" only in the twins; P4's column is named random_noise in the
# leak and extra_draw in the twins.
ALLOWED_SIGNS = {
    "P3": {"length as shown", "word 'ok' in every twin, no leak"},
    "P4": {
        "word 'random_noise' in every leak, no twin",
        "word 'extra_draw' in every twin, no leak",
    },
}


@pytest.mark.parametrize("kind", GUESS_TYPES)
def test_nothing_but_the_plant_tells_a_guess_type_from_its_twins(built: Built, kind: str) -> None:
    found = set(separating(built.pack, kind))
    assert found <= ALLOWED_SIGNS.get(kind, set()), found


# Review round 2, point 13: not only perfect separation, and not only one seed. With ten
# groups the best of many signs sorts about 70 % right by chance; 80 % is the limit here.
ALLOWED_WORDS = {"P4": {"word 'random_noise'", "word 'extra_draw'"}}


def test_a_seed_that_cannot_make_every_group_is_refused() -> None:
    """Review round 3, point 7: seed 1 makes no L8 group; that is a problem, not silence."""
    problems = builtin_problems(build_builtin(1))
    assert any(p.startswith("L8: only 0 of 10 groups") for p in problems)


@pytest.mark.parametrize("seed", [7, 11])
def test_no_sign_sorts_a_guess_type_much_better_than_chance(seed: int) -> None:
    pack = build_builtin(seed).pack
    for kind in GUESS_TYPES:
        best = [
            (s, a) for s, a in best_signs(pack, kind, 5) if s not in ALLOWED_WORDS.get(kind, ())
        ]
        assert best[0][1] <= 0.8, (seed, kind, best[:2])


def test_l10_twins_carry_the_same_footprint_as_their_leaks(built: Built) -> None:
    """Review round 3, point 6: every score is three digits from 256 to 767, so the first two
    status bits of each score differ; the twins' statuses spell four pupils' scores and differ
    there too, so the footprint is not a tell."""
    for kind in ("L10", "P3"):
        for group in built.groups[kind]:
            for inst in group.instances:
                if inst.role == "plain_twin":
                    continue
                st = inst.table.values("status")
                assert all(st[a] != st[a + 1] for a in (0, 10, 20, 30)), (group.name, inst.role)
