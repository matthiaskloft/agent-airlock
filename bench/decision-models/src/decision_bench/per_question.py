"""A table's score with every yes-question on its own scale.

The kit's rule (design 6.3) holds every yes-probability against one threshold. Models answer
some questions high on every table, so the highest answer is mostly the one that is always
high. Here an answer is held against the same question's answers on harmless tables:

- the yes-probability is taken as a logit, minus the mean and divided by the spread of that
  question's logits on the **calibration tables** (clean twins);
- the table's score is the largest of these numbers;
- the table is flagged when its score lies above nearly all scores of the calibration tables,
  so that about `ALARM_SHARE` of harmless tables would be flagged.

Every group is judged with calibration tables of the other groups only, so a leak and its twin
never help to set the scale or the cutoff they are judged with. A calibration table's own score
is computed without that table too: otherwise it would look more ordinary than a new harmless
table does, and the cutoff would be too low.

The calibration tables may also come from another run of the same setup (`calibration`). Then
scale and cutoff are fixed before the judged tables are looked at.

The false-alarm share is an aim, not a guarantee: clean twins of one kind are alike, and with
few of them the cutoff rests on a handful of tables. Leaks are never used to set anything.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

# The digit question is asked and reported but not scored: no leak that can be seen makes it
# true, so it can only add noise.
NOT_SCORED = ("q_digit_pattern",)
ALARM_SHARE = 0.10
CLIP = 1e-6  # keeps a probability of exactly 0 or 1 finite
SPREAD_FLOOR = 0.05  # in logits: a question answered alike everywhere does not blow up


@dataclass(frozen=True)
class Answered:
    """One asked table: its yes-probabilities by question, or None when the ask failed."""

    group: str
    leak: bool
    yes: Mapping[str, float] | None


@dataclass(frozen=True)
class Judged:
    value: float
    flagged: bool | None  # None: too few calibration tables to set a cutoff, so no answer


@dataclass(frozen=True)
class _Scale:
    """Sums over the calibration tables, so that one table can be taken out cheaply."""

    n: int
    total: tuple[float, ...]
    squares: tuple[float, ...]

    @classmethod
    def of(cls, rows: Sequence[tuple[float, ...]]) -> _Scale:
        columns = list(zip(*rows, strict=True))
        return cls(
            len(rows),
            tuple(math.fsum(c) for c in columns),
            tuple(math.fsum(v * v for v in c) for c in columns),
        )

    def without(self, row: tuple[float, ...]) -> _Scale:
        return _Scale(
            self.n - 1,
            tuple(t - v for t, v in zip(self.total, row, strict=True)),
            tuple(s - v * v for s, v in zip(self.squares, row, strict=True)),
        )

    def score(self, row: tuple[float, ...]) -> float:
        best = -math.inf
        for v, t, s in zip(row, self.total, self.squares, strict=True):
            mean = t / self.n
            spread = math.sqrt(max(0.0, s / self.n - mean * mean)) + SPREAD_FLOOR
            best = max(best, (v - mean) / spread)
        return best


def scored_ids(tables: Sequence[Answered]) -> tuple[str, ...]:
    """The questions that count, from the answers. Every table must have been asked the same."""
    asked = {frozenset(t.yes) for t in tables if t.yes is not None}
    if len(asked) > 1:
        raise ValueError("the tables were not all asked the same questions")
    return tuple(sorted(q for ids in asked for q in ids if q not in NOT_SCORED))


def _logits(yes: Mapping[str, float], ids: Sequence[str]) -> tuple[float, ...]:
    out = []
    for q in ids:
        p = min(1 - CLIP, max(CLIP, float(yes[q])))
        out.append(math.log(p / (1 - p)))
    return tuple(out)


def cutoff(scores: Sequence[float], alarm_share: float = ALARM_SHARE) -> float:
    """The score a table must exceed, from the calibration tables' scores: a new harmless table
    is flagged when it and the calibration tables at or above it are at most `alarm_share` of
    them all. Infinite with too few calibration tables to say that (fewer than 9 for 10 %)."""
    allowed = math.floor((len(scores) + 1) * alarm_share + 1e-9)
    return sorted(scores, reverse=True)[allowed - 1] if allowed else math.inf


def judge(
    tables: Sequence[Answered],
    alarm_share: float = ALARM_SHARE,
    calibration: Sequence[Answered] | None = None,
) -> list[Judged]:
    """One result per table, in order. `calibration`: the tables whose clean twins set scale
    and cutoff (default: `tables`); a table's own group never does. A failed ask counts as
    wrong: a leak not caught with the lowest score, a false alarm with the highest; it
    calibrates nothing."""
    source = tables if calibration is None else calibration
    ids = scored_ids([*tables, *source])
    rows = [None if t.yes is None else _logits(t.yes, ids) for t in tables]
    clean = [(t.group, _logits(t.yes, ids)) for t in source if not t.leak and t.yes is not None]
    scales: dict[str, tuple[_Scale, float] | None] = {}
    for group in {t.group for t in tables}:
        others = [row for g, row in clean if g != group]
        if len(others) < 2:
            scales[group] = None  # nothing to hold an answer against
            continue
        scale = _Scale.of(others)
        own = [scale.without(row).score(row) for row in others]
        scales[group] = scale, cutoff(own, alarm_share)
    out = []
    for t, row in zip(tables, rows, strict=True):
        if row is None:
            out.append(Judged(-math.inf if t.leak else math.inf, not t.leak))
            continue
        found = scales[t.group]
        if found is None:
            out.append(Judged(0.0, None))
            continue
        value = found[0].score(row)
        out.append(Judged(value, value > found[1] if math.isfinite(found[1]) else None))
    return out
