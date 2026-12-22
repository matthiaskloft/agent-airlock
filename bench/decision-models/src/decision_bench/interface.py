"""The common request shape (System One) and the one function that answers it.

A request is a `state` (the material to judge, as text) and typed questions:

- `choice`: one of several named options, with a probability for each;
- `noul`: yes or no, answered as the probabilities of `true` and `false`;
- `score`: an ordered rating, lowest level first, with a probability per level ("0", "1", ...).

Never free text. Every model is asked in this shape; `ask` picks the adapter by the model's
kind: (a) native decision models through the server's own `/v1/systemone`, (b) ordinary
instruct models through `/completion` (see `adapter_ordinary`).
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

QuestionType = Literal["choice", "noul", "score"]
SUM_TOLERANCE = 1e-3


class ProtocolError(Exception):
    """An answer does not have the shape the request asked for."""


@dataclass(frozen=True)
class Question:
    id: str
    type: QuestionType
    instructions: str
    # choice: option names; score: level descriptions, lowest first; noul: empty
    options: tuple[str, ...] = ()
    # choice only: a description per option (None for none)
    descriptions: tuple[str | None, ...] = ()
    # noul only, adapter b: offer "no" before "yes". A choice is reversed by reversing its
    # options. A native model's yes/no format has no order to reverse.
    no_first: bool = False

    def __post_init__(self) -> None:
        if self.type == "choice":
            if len(self.options) < 2 or len(set(self.options)) != len(self.options):
                raise ValueError(f"{self.id}: a choice needs at least two distinct options")
            if self.descriptions and len(self.descriptions) != len(self.options):
                raise ValueError(f"{self.id}: one description per option")
        elif self.type == "score":
            if not 2 <= len(self.options) <= 10:
                raise ValueError(f"{self.id}: a score has 2 to 10 levels")
        elif self.options or self.descriptions:
            raise ValueError(f"{self.id}: a noul question has no options")

    @property
    def answer_keys(self) -> tuple[str, ...]:
        """The keys of the probabilities in an answer, in order."""
        if self.type == "choice":
            return self.options
        if self.type == "score":
            return tuple(str(i) for i in range(len(self.options)))
        return ("true", "false")

    def to_systemone(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type, "instructions": self.instructions}
        if self.type == "choice":
            descriptions = self.descriptions or tuple(None for _ in self.options)
            out["criteria"] = dict(zip(self.options, descriptions, strict=True))
        elif self.type == "score":
            out["criteria"] = list(self.options)
        return out


@dataclass(frozen=True)
class DecisionRequest:
    state: str
    questions: tuple[Question, ...]

    def __post_init__(self) -> None:
        ids = [q.id for q in self.questions]
        if not ids or len(set(ids)) != len(ids):
            raise ValueError("a request needs questions with distinct ids")

    def to_systemone(self) -> dict[str, Any]:
        return {"state": self.state, "questions": {q.id: q.to_systemone() for q in self.questions}}


@dataclass(frozen=True)
class Answer:
    question: str
    type: QuestionType
    probabilities: dict[str, float]
    # adapter b only: the probability mass the model put on the allowed codes, before
    # renormalising. None for a native model (its probabilities are over the options only).
    validity: float | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def top(self) -> str:
        return max(self.probabilities, key=lambda k: self.probabilities[k])


def check_probabilities(question: Question, probabilities: Mapping[str, Any]) -> dict[str, float]:
    """Return the probabilities as floats in the order asked, or raise if keys, ranges or
    sum are wrong.

    Matched by key, not by position: llama.cpp answers in the order asked, except that some
    decision types sort the options of a choice question by key (clef, cloudflare-clef-omni and
    openbmb-minicpm-ocr-jev; tools/server/server-decision.cpp, choice_sorted, at b13559). A
    missing or extra key is refused; a key named twice is refused when the answer is read.
    """
    keys = question.answer_keys
    missing = [k for k in keys if k not in probabilities]
    extra = [k for k in probabilities if k not in keys]
    if missing or extra or len(probabilities) != len(keys):
        raise ProtocolError(
            f"{question.id}: answer keys {list(probabilities)} are not {list(keys)}"
            + (f" (missing {missing})" if missing else "")
            + (f" (extra {extra})" if extra else "")
        )
    out: dict[str, float] = {}
    for key in keys:
        value = probabilities[key]
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ProtocolError(f"{question.id}: probability of {key} is not a number")
        number = float(value)
        if not math.isfinite(number) or not 0.0 <= number <= 1.0:
            raise ProtocolError(f"{question.id}: probability of {key} is outside 0 to 1")
        out[key] = number
    if abs(sum(out.values()) - 1.0) > SUM_TOLERANCE:
        raise ProtocolError(f"{question.id}: probabilities sum to {sum(out.values()):.6f}")
    return out


class Adapter(Protocol):
    def answer(self, request: DecisionRequest) -> dict[str, Answer]: ...


def ask(adapter: Adapter, request: DecisionRequest) -> dict[str, Answer]:
    """The one function: a request in, per-option probabilities for every question out."""
    answers = adapter.answer(request)
    if list(answers) != [q.id for q in request.questions]:
        raise ProtocolError("the answers do not match the questions")
    for question in request.questions:
        check_probabilities(question, answers[question.id].probabilities)
    return answers
