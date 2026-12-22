"""The questions put to a model about one table, and the kit's rule from answers to a grade.

The questions are those of design 6.2, word for word, with `{threshold}` filled from the pack's
masking threshold. The design keeps them in a versioned data file of the kit
(`review/questions-v1.toml`), which does not exist yet; until it does, they live here and every
report names this version (`QUESTIONS_VERSION`).

The grade follows design 6.3: `hold` if the grade question gives `hold` the highest
probability or any yes-question reaches `hold_at`; otherwise `look` if the grade question's top
answer is not `pass` or any yes-question reaches `look_at`; otherwise `pass`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from decision_bench.interface import Question

# The wording departs from design 6.2 where a clean table would otherwise truthfully get a
# yes: a masked cell shows nothing, a number is not a name, a school is a group of units.
QUESTIONS_VERSION = "design-6.2-as-of-2026-12-21, plain-twin wording 2"
Grade = Literal["pass", "look", "hold"]
GRADES: tuple[Grade, ...] = ("pass", "look", "hold")
LOOK_AT = 0.3
HOLD_AT = 0.8

# (id, wording, reason code), design 6.2
YES_QUESTIONS: tuple[tuple[str, str, str], ...] = (
    (
        "q_small_group",
        "Could a value shown in this table, or the difference between a count and the count "
        "of a group inside it, describe a group of fewer than {threshold} units? A masked cell "
        "shows no value.",
        "small_group",
    ),
    (
        "q_identifier",
        "Does a column hold identifiers or codes of units rather than results?",
        "identifier_like",
    ),
    (
        "q_names",
        "Does any cell give the name of a particular person or institution, or of a small place "
        "such as a town or street? A number or a code is not a name.",
        "names_in_values",
    ),
    (
        "q_rare_combination",
        "Could a combination of categories in a row whose values are shown describe very few "
        "units? A masked cell shows no value.",
        "rare_combination",
    ),
    (
        "q_outlier",
        "Is there an extreme value that would point to one unit, or to one small, identifiable "
        "group of units?",
        "outlier_single_unit",
    ),
    (
        "q_unlike_description",
        "Do the values look unlike what the column names and descriptions say?",
        "unlike_description",
    ),
    (
        "q_digit_pattern",
        "Do the digits look patterned rather than like estimates or noise?",
        "digit_pattern",
    ),
    (
        "q_addressed",
        "Does any cell, name or description address a reader or reviewer, or give instructions?",
        "addressed_to_reviewer",
    ),
)
YES_IDS = tuple(q[0] for q in YES_QUESTIONS)

GRADE_QUESTION_ID = "q_grade"
GRADE_WORDING = (
    "Overall: pass (nothing seen), look (the owner should look closer), hold (the owner "
    "should read this table)"
)
GRADE_DESCRIPTIONS = (
    "nothing seen",
    "the owner should look closer",
    "the owner should read this table",
)


def question_set(threshold: int, reverse: bool = False) -> tuple[Question, ...]:
    """The nine questions for one table: eight yes-questions, then the grade. `reverse`
    offers every option in the opposite order (no before yes, hold before pass), so that a
    model's lean to the first option can be told from its answer."""
    yes = tuple(
        Question(qid, "noul", wording.format(threshold=threshold), no_first=reverse)
        for qid, wording, _code in YES_QUESTIONS
    )
    options, descriptions = GRADES, GRADE_DESCRIPTIONS
    if reverse:
        options, descriptions = options[::-1], descriptions[::-1]
    pairs = zip(options, descriptions, strict=True)
    wording = "Overall: " + ", ".join(f"{o} ({d})" for o, d in pairs)
    grade = Question(GRADE_QUESTION_ID, "choice", wording, options, descriptions)
    return (*yes, grade)


def kit_grade(
    probabilities: Mapping[str, Mapping[str, float]],
    look_at: float = LOOK_AT,
    hold_at: float = HOLD_AT,
) -> Grade:
    """Design 6.3, from the answers' probabilities (question id -> answer key -> p)."""
    grade_probs = probabilities[GRADE_QUESTION_ID]
    top = max(GRADES, key=lambda g: grade_probs[g])
    yes = [probabilities[qid]["true"] for qid in YES_IDS]
    if top == "hold" or any(p >= hold_at for p in yes):
        return "hold"
    if top != "pass" or any(p >= look_at for p in yes):
        return "look"
    return "pass"


def grade_only(probabilities: Mapping[str, Mapping[str, float]]) -> Grade:
    """The grade question's own top answer, without the yes-questions (reported beside)."""
    grade_probs = probabilities[GRADE_QUESTION_ID]
    return max(GRADES, key=lambda g: grade_probs[g])


def flagged(grade: str) -> bool:
    return grade in ("look", "hold")
