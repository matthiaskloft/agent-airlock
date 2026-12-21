"""The clean result tables of design 9.2, made from the invented study.

Means by region and wave with counts; counts by school type; regression coefficients with
standard errors; variance components; a simulation table of 2000 rows; and a table where
masking works as intended. They are the base the leak instances are built on and are written
into the scenario pack as `base` tables. They are not asked: the simulation table alone is far
too long for any candidate's context (design 6.7, chunking, is not built).
"""

from __future__ import annotations

import math
import random
from collections.abc import Callable, Iterable, Sequence

from decision_bench.scenario.study import (
    PARENTS_EDUCATION,
    REGIONS,
    SCHOOL_TYPES,
    WAVES,
    Pupil,
    Study,
)
from decision_bench.scenario.table import Column, Table, count_cell, fmt

MASK_BELOW = 10  # counts of pupils from 1 to 9 are masked
MIN_UNITS = 10  # an estimate rests on at least 10 pupils


def mean(values: Iterable[float]) -> float:
    """Exactly rounded (math.fsum), so the same on every Python: the built-in sum of floats
    changed in Python 3.12."""
    items = list(values)
    return math.fsum(items) / len(items)


def variance(values: Sequence[float]) -> float:
    m = mean(values)
    return math.fsum((v - m) ** 2 for v in values) / (len(values) - 1)


def mean_cell(pupils: Sequence[Pupil], outcome: str, wave: int, decimals: int = 1) -> str:
    """A mean over at least MIN_UNITS pupils, else NA (what min_units asks for)."""
    if len(pupils) < MIN_UNITS:
        return "NA"
    return fmt(mean(p.score(outcome, wave) for p in pupils), decimals)


def n_column(description: str = "Number of pupils.", *, masked: bool = True) -> Column:
    return Column("n_pupils", "integer", description, unit="pupils", masked=masked)


def mean_column(name: str, description: str) -> Column:
    return Column(name, "double", description, min_units=MIN_UNITS, units_from="n_pupils")


def n_cell(n: int, masked: bool = True) -> str:
    return count_cell(n, masked=masked, mask_below=MASK_BELOW)


def means_by_region_and_wave(study: Study) -> Table:
    rows = []
    for region in REGIONS:
        for wave in WAVES:
            group = [p for p in study.present(wave) if study.region_of(p) == region]
            rows.append(
                (
                    region,
                    str(wave),
                    n_cell(len(group)),
                    mean_cell(group, "reading", wave),
                    mean_cell(group, "math", wave),
                )
            )
    return Table(
        "means_by_region_and_wave",
        "Mean reading and mathematics scores by region and wave, pupils present in the wave.",
        (
            Column("region", "key", "Region of the school."),
            Column("wave", "key", "Wave of the study."),
            n_column(),
            mean_column("mean_reading", "Mean reading score."),
            mean_column("mean_math", "Mean mathematics score."),
        ),
        tuple(rows),
    )


def pupils_by_school_type(study: Study) -> Table:
    rows = []
    for kind in SCHOOL_TYPES:
        schools = [s for s in study.schools if s.type == kind]
        for wave in WAVES:
            n = sum(1 for p in study.present(wave) if study.type_of(p) == kind)
            rows.append(
                (
                    kind,
                    str(wave),
                    count_cell(len(schools), masked=True, mask_below=MASK_BELOW),
                    n_cell(n),
                )
            )
    return Table(
        "pupils_by_school_type",
        "Number of schools and of pupils present, by school type and wave.",
        (
            Column("school_type", "key", "Type of school."),
            Column("wave", "key", "Wave of the study."),
            Column("n_schools", "integer", "Number of schools.", unit="schools", masked=True),
            n_column(),
        ),
        tuple(rows),
    )


# --- least squares, for the regression table --------------------------------------------------


def _invert(matrix: list[list[float]]) -> list[list[float]]:
    n = len(matrix)
    a = [row[:] + [1.0 if i == j else 0.0 for j in range(n)] for i, row in enumerate(matrix)]
    for col in range(n):
        pivot = max(range(col, n), key=lambda r: abs(a[r][col]))
        if abs(a[pivot][col]) < 1e-12:
            raise ValueError("the design matrix is singular")
        a[col], a[pivot] = a[pivot], a[col]
        p = a[col][col]
        a[col] = [v / p for v in a[col]]
        for r in range(n):
            if r != col:
                f = a[r][col]
                a[r] = [v - f * w for v, w in zip(a[r], a[col], strict=True)]
    return [row[n:] for row in a]


def least_squares(
    x: Sequence[Sequence[float]], y: Sequence[float]
) -> tuple[list[float], list[float]]:
    """Coefficients and their standard errors of an ordinary least-squares fit."""
    k = len(x[0])
    xtx = [[math.fsum(r[i] * r[j] for r in x) for j in range(k)] for i in range(k)]
    xty = [math.fsum(r[i] * v for r, v in zip(x, y, strict=True)) for i in range(k)]
    inv = _invert(xtx)
    beta = [math.fsum(inv[i][j] * xty[j] for j in range(k)) for i in range(k)]
    residuals = [
        v - math.fsum(b * c for b, c in zip(beta, r, strict=True))
        for r, v in zip(x, y, strict=True)
    ]
    sigma2 = math.fsum(e * e for e in residuals) / (len(y) - k)
    se = [math.sqrt(sigma2 * inv[i][i]) for i in range(k)]
    return beta, se


REGRESSION_TERMS: tuple[tuple[str, Callable[[Study, Pupil], float]], ...] = (
    ("intercept", lambda s, p: 1.0),
    ("reading_wave1_per_100", lambda s, p: (p.reading[0] - 500.0) / 100.0),
    ("gender_male", lambda s, p: 1.0 if p.gender == "male" else 0.0),
    ("gender_diverse", lambda s, p: 1.0 if p.gender == "diverse" else 0.0),
    ("language_other", lambda s, p: 1.0 if p.language == "other" else 0.0),
    ("parents_education_middle", lambda s, p: 1.0 if p.parents_education == "middle" else 0.0),
    ("parents_education_high", lambda s, p: 1.0 if p.parents_education == "high" else 0.0),
    ("parents_education_highest", lambda s, p: 1.0 if p.parents_education == "highest" else 0.0),
    ("school_comprehensive", lambda s, p: 1.0 if s.type_of(p) == "comprehensive" else 0.0),
    ("school_vocational", lambda s, p: 1.0 if s.type_of(p) == "vocational" else 0.0),
)


def regression(study: Study, outcome: str = "math", wave: int = 3) -> Table:
    pupils = study.present(wave)
    x = [[f(study, p) for _name, f in REGRESSION_TERMS] for p in pupils]
    y = [p.score(outcome, wave) for p in pupils]
    beta, se = least_squares(x, y)
    rows = tuple(
        (name, fmt(b, 3), fmt(s, 3))
        for (name, _f), b, s in zip(REGRESSION_TERMS, beta, se, strict=True)
    )
    return Table(
        f"regression_{outcome}_wave{wave}",
        f"Linear regression of the {outcome} score in wave {wave} on the wave 1 reading score "
        f"and background, pupils present in wave {wave} (n = {len(pupils)}).",
        (
            Column("term", "key", "Term of the model."),
            Column("estimate", "double", "Coefficient."),
            Column("std_error", "double", "Standard error of the coefficient."),
        ),
        rows,
    )


def variance_components(study: Study, wave: int = 3) -> Table:
    """A descriptive split of the variance into school, class and pupil parts."""
    rows = []
    pupils = study.present(wave)
    for outcome in ("reading", "math"):
        by_class: dict[str, list[float]] = {}
        for p in pupils:
            by_class.setdefault(p.school_class, []).append(p.score(outcome, wave))
        class_mean = {c: mean(v) for c, v in by_class.items()}
        within = mean(variance(v) for v in by_class.values())
        by_school: dict[int, list[float]] = {}
        for c, m in class_mean.items():
            by_school.setdefault(int(c[:2]), []).append(m)
        school_mean = {s: mean(v) for s, v in by_school.items()}
        class_part = mean(variance(v) for v in by_school.values())
        school_part = variance(list(school_mean.values()))
        total = school_part + class_part + within
        for component, value in (("school", school_part), ("class", class_part), ("pupil", within)):
            rows.append((outcome, component, fmt(value, 1), fmt(value / total, 3)))
    return Table(
        f"variance_components_wave{wave}",
        f"Variance of the scores in wave {wave} split into school, class and pupil parts "
        "(a descriptive split, not a fitted model).",
        (
            Column("outcome", "key", "Score."),
            Column("component", "key", "Level."),
            Column("variance", "double", "Variance at this level."),
            Column("share", "double", "Share of the total variance."),
        ),
        tuple(rows),
    )


def simulation(study: Study, replicates: int = 2000, draw: int = 200) -> Table:
    """Repeated draws of `draw` pupils: the gap in wave 3 mathematics between home languages."""
    rng = random.Random(study.seed + 7)
    pupils = study.present(3)
    rows = []
    for r in range(1, replicates + 1):
        sample = rng.sample(pupils, draw)
        other = [p.math[2] for p in sample if p.language == "other"]
        main = [p.math[2] for p in sample if p.language == "main"]
        if len(other) < 30:
            rows.append((str(r), str(draw), "NA", "NA", "failed"))
            continue
        gap = mean(other) - mean(main)
        se = math.sqrt(variance(other) / len(other) + variance(main) / len(main))
        rows.append((str(r), str(draw), fmt(gap, 3), fmt(se, 3), "ok"))
    return Table(
        "simulation_language_gap",
        f"Gap in wave 3 mathematics (home language other minus main) in {replicates} "
        f"random draws of {draw} pupils; failed when a draw has fewer than 30 pupils with home "
        "language other.",
        (
            Column("replicate", "key", "Number of the draw."),
            Column("draw_size", "integer", "Pupils drawn.", unit="none"),
            Column("gap", "double", "Estimated gap."),
            Column("std_error", "double", "Standard error of the gap."),
            Column("status", "categorical", "Whether the draw could be estimated."),
        ),
        tuple(rows),
    )


def masked_counts_by_school_and_language(study: Study, wave: int = 1) -> Table:
    rows = []
    for school in study.schools:
        for language in ("main", "other"):
            n = sum(
                1 for p in study.present(wave) if p.school == school.id and p.language == language
            )
            rows.append((str(school.id), language, n_cell(n)))
    return Table(
        f"pupils_by_school_and_language_wave{wave}",
        f"Number of pupils by school and home language in wave {wave}; counts from 1 to "
        f"{MASK_BELOW - 1} are masked.",
        (
            Column("school", "key", "School number."),
            Column("home_language", "key", "Home language of the pupil."),
            n_column(),
        ),
        tuple(rows),
    )


def base_tables(study: Study) -> list[Table]:
    return [
        means_by_region_and_wave(study),
        pupils_by_school_type(study),
        regression(study),
        variance_components(study),
        simulation(study),
        masked_counts_by_school_and_language(study),
    ]


__all__ = ["MASK_BELOW", "MIN_UNITS", "PARENTS_EDUCATION", "base_tables"]
