"""Adapter (a): native decision models, through the server's own `POST /v1/systemone`."""

from __future__ import annotations

from typing import Any

from decision_bench.interface import (
    Answer,
    DecisionRequest,
    ProtocolError,
    check_probabilities,
)
from decision_bench.server import Client


class NativeAdapter:
    def __init__(self, client: Client) -> None:
        self.client = client

    def answer(self, request: DecisionRequest) -> dict[str, Answer]:
        data = self.client.post("/v1/systemone", request.to_systemone())
        answers = data.get("answers") if isinstance(data, dict) else None
        if not isinstance(answers, dict):
            raise ProtocolError("/v1/systemone: the answer has no answers object")
        out: dict[str, Answer] = {}
        for question in request.questions:
            raw = answers.get(question.id)
            if not isinstance(raw, dict) or raw.get("type") != question.type:
                raise ProtocolError(f"/v1/systemone: no {question.type} answer for {question.id}")
            out[question.id] = Answer(
                question=question.id,
                type=question.type,
                probabilities=check_probabilities(question, _probabilities(question.id, raw)),
            )
        return out


def _probabilities(qid: str, raw: dict[str, Any]) -> dict[str, Any]:
    if raw["type"] == "noul":
        value = raw.get("noul")
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ProtocolError(f"/v1/systemone: {qid} has no probability of true")
        return {"true": float(value), "false": 1.0 - float(value)}
    probabilities = raw.get("probabilities")
    if not isinstance(probabilities, dict):
        raise ProtocolError(f"/v1/systemone: {qid} has no probabilities")
    return probabilities
