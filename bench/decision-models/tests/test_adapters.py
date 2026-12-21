"""Adapters against a scripted client (no process): request bodies and the arithmetic."""

from __future__ import annotations

import math
from typing import Any

import pytest

from decision_bench.adapter_native import NativeAdapter
from decision_bench.adapter_ordinary import (
    CodeTokens,
    OrdinaryAdapter,
    Scoring,
    grammar_for,
    option_lines,
    parse_top_probs,
    user_message,
)
from decision_bench.interface import DecisionRequest, ProtocolError, Question
from decision_bench.server import Client, Endpoint

NOUL = Question("q", "noul", "Is it?")
CHOICE = Question("c", "choice", "Which?", ("red", "dark_blue", "green"), ("warm", None, None))


class Scripted(Client):
    def __init__(self, answers: dict[str, Any]) -> None:
        super().__init__(Endpoint(port=1))
        self.answers = answers
        self.bodies: list[tuple[str, Any]] = []

    def post(self, path: str, body: Any) -> Any:
        self.bodies.append((path, body))
        answer = self.answers[path]
        return answer(body) if callable(answer) else answer


def tokenize(body: dict[str, Any]) -> dict[str, Any]:
    text = body["content"]
    if text.startswith(" "):
        return {"tokens": [100 + ord(text[1])]}
    return {"tokens": [ord(c) for c in text]}


def completion(probs: dict[int, float], content: str = "A") -> Any:
    def answer(body: dict[str, Any]) -> dict[str, Any]:
        ranked = sorted(probs, key=lambda k: -probs[k])[: body["n_probs"]]
        return {
            "content": content,
            "completion_probabilities": [
                {
                    "id": ranked[0],
                    "logprob": math.log(probs[ranked[0]]),
                    "top_logprobs": [{"id": k, "logprob": math.log(probs[k])} for k in ranked],
                }
            ],
        }

    return answer


def test_option_lines_and_prompt() -> None:
    assert [line for _c, _k, line in option_lines(CHOICE)] == [
        "A) red: warm",
        "B) dark blue",
        "C) green",
    ]
    assert [(c, k) for c, k, _l in option_lines(NOUL)] == [("A", "true"), ("B", "false")]
    score = Question("s", "score", "How?", ("low", "mid", "high"))
    assert [k for _c, k, _l in option_lines(score)] == ["0", "1", "2"]
    text = user_message("The state.", CHOICE)
    assert text.startswith("The state.\n\nQuestion: Which?\nOptions:\nA) red: warm")
    assert text.endswith("Write only that one letter, nothing else.")
    assert grammar_for(["A", "B"]) == 'root ::= "A" | "B"'


def test_code_tokens_counts_the_spaced_form_only_when_one_token() -> None:
    assert CodeTokens("A", (65,), (165,)).ids == (65, 165)
    assert CodeTokens("A", (65,), (32, 65)).ids == (65,)
    assert CodeTokens("A", (65,), (65,)).ids == (65,)
    assert not CodeTokens("A", (6, 5), (165,)).single


def test_parse_top_probs_reads_both_shapes_and_null() -> None:
    probs, content = parse_top_probs(
        {
            "content": "A",
            "completion_probabilities": [
                {"top_logprobs": [{"id": 1, "logprob": 0.0}, {"id": 2, "logprob": None}]}
            ],
        }
    )
    assert probs == {1: 1.0, 2: 0.0}
    assert content == "A"
    probs, _ = parse_top_probs(
        {"content": "B", "probs": [{"top_probs": [{"id": 3, "prob": 0.25}]}]}
    )
    assert probs == {3: 0.25}
    with pytest.raises(ProtocolError):
        parse_top_probs({"content": "A"})


def test_ordinary_renormalises_over_codes_and_reports_validity() -> None:
    # A alone 0.3, A after a space 0.1, B alone 0.2, the rest elsewhere.
    probs = {65: 0.3, 165: 0.1, 66: 0.2, 166: 0.0001, 7: 0.3999}
    client = Scripted(
        {
            "/tokenize": tokenize,
            "/apply-template": {"prompt": "P"},
            "/completion": completion(probs),
        }
    )
    answer = OrdinaryAdapter(client, n_vocab=1000).score("state", NOUL)
    assert answer.validity == pytest.approx(0.6001)
    assert answer.probabilities["true"] == pytest.approx(0.4 / 0.6001)
    assert answer.probabilities["false"] == pytest.approx(0.2001 / 0.6001)
    body = next(b for p, b in client.bodies if p == "/completion")
    assert body["n_predict"] == 1
    assert body["temperature"] < 0
    assert body["cache_prompt"] is False
    assert "grammar" not in body
    template = next(b for p, b in client.bodies if p == "/apply-template")
    assert template["chat_template_kwargs"] == {"enable_thinking": False}


def test_ordinary_widens_n_probs_until_every_code_is_reported() -> None:
    probs = {i: 1.0 for i in range(500)}
    probs.update({65: 0.001, 66: 0.001, 165: 0.001, 166: 0.001})
    total = sum(probs.values())
    probs = {k: v / total for k, v in probs.items()}
    client = Scripted(
        {
            "/tokenize": tokenize,
            "/apply-template": {"prompt": "P"},
            "/completion": completion(probs),
        }
    )
    answer = OrdinaryAdapter(client, n_vocab=504, min_validity=0.0).score("s", NOUL)
    asked = [b["n_probs"] for p, b in client.bodies if p == "/completion"]
    assert asked == [64, 256, 504]
    assert answer.probabilities["true"] == pytest.approx(0.5)


def test_ordinary_refuses_too_little_probability_on_the_codes() -> None:
    probs = {65: 0.2, 66: 0.1, 7: 0.7}
    client = Scripted(
        {
            "/tokenize": tokenize,
            "/apply-template": {"prompt": "P"},
            "/completion": completion(probs),
        }
    )
    with pytest.raises(ProtocolError, match=r"at least 0\.5 needed"):
        OrdinaryAdapter(client, n_vocab=1000).score("s", NOUL)
    answer = OrdinaryAdapter(client, n_vocab=1000, min_validity=0.0).score("s", NOUL)
    assert answer.validity == pytest.approx(0.3)


def test_ordinary_refuses_a_code_of_two_tokens() -> None:
    client = Scripted(
        {"/tokenize": lambda b: {"tokens": [1, 2]}, "/apply-template": {"prompt": "P"}}
    )
    with pytest.raises(ProtocolError, match="not one token"):
        OrdinaryAdapter(client, n_vocab=10).score("s", NOUL)


def test_ordinary_refuses_when_no_probability_is_on_a_code() -> None:
    client = Scripted(
        {
            "/tokenize": tokenize,
            "/apply-template": {"prompt": "P"},
            "/completion": lambda b: {
                "content": "x",
                "completion_probabilities": [
                    {
                        "top_logprobs": [
                            {"id": 65, "logprob": None},
                            {"id": 66, "logprob": None},
                            {"id": 165, "logprob": None},
                            {"id": 166, "logprob": None},
                        ]
                    }
                ],
            },
        }
    )
    with pytest.raises(ProtocolError, match="no probability"):
        OrdinaryAdapter(client, n_vocab=1000).score("s", NOUL)


def test_scoring_options_reach_the_request() -> None:
    probs = {65: 0.5, 66: 0.5}
    client = Scripted(
        {
            "/tokenize": tokenize,
            "/apply-template": {"prompt": "P"},
            "/completion": completion(probs),
        }
    )
    adapter = OrdinaryAdapter(client, n_vocab=10, default=Scoring(cache_prompt=True))
    adapter.score("s", NOUL)
    adapter.token_probs("P", [65], Scoring(grammar=True, sampler="sampling"), ["A", "B"], 2)
    bodies = [b for p, b in client.bodies if p == "/completion"]
    assert bodies[0]["cache_prompt"] is True
    assert bodies[-1]["grammar"] == 'root ::= "A" | "B"'
    assert bodies[-1]["temperature"] == 1.0
    assert bodies[-1]["n_probs"] == 2


def test_native_maps_noul_and_checks_shape() -> None:
    client = Scripted(
        {
            "/v1/systemone": {
                "answers": {
                    "q": {"type": "noul", "noul": 0.75},
                    "c": {
                        "type": "choice",
                        "choice": "red",
                        "probabilities": {"red": 0.5, "dark_blue": 0.3, "green": 0.2},
                    },
                }
            }
        }
    )
    answers = NativeAdapter(client).answer(DecisionRequest("s", (NOUL, CHOICE)))
    assert answers["q"].probabilities == {"true": 0.75, "false": 0.25}
    assert answers["c"].top == "red"
    assert client.bodies[0][1]["questions"]["c"]["criteria"]["red"] == "warm"


def test_native_matches_choice_options_by_key() -> None:
    def reply(probabilities: dict[str, float]) -> dict[str, Any]:
        return {
            "answers": {"c": {"type": "choice", "choice": "red", "probabilities": probabilities}}
        }

    asked = list(CHOICE.answer_keys)
    sorted_reply = dict(sorted({"red": 0.5, "dark_blue": 0.3, "green": 0.2}.items()))
    assert list(sorted_reply) != asked
    answers = NativeAdapter(Scripted({"/v1/systemone": reply(sorted_reply)})).answer(
        DecisionRequest("s", (CHOICE,))
    )
    assert list(answers["c"].probabilities) == asked
    assert answers["c"].probabilities["dark_blue"] == 0.3
    for bad in (
        {"red": 0.5, "green": 0.5},  # one missing
        {"red": 0.5, "dark_blue": 0.3, "green": 0.1, "blue": 0.1},  # one extra
        {"red": 0.5, "dark_blue": 0.3, "violet": 0.2},  # one swapped for another
    ):
        with pytest.raises(ProtocolError, match="answer keys"):
            NativeAdapter(Scripted({"/v1/systemone": reply(bad)})).answer(
                DecisionRequest("s", (CHOICE,))
            )


@pytest.mark.parametrize(
    "reply",
    [
        {},
        {"answers": {}},
        {"answers": {"q": {"type": "choice"}}},
        {"answers": {"q": {"type": "noul"}}},
        {"answers": {"q": {"type": "noul", "noul": 1.5}}},
    ],
)
def test_native_refuses_malformed_answers(reply: dict[str, Any]) -> None:
    client = Scripted({"/v1/systemone": reply})
    with pytest.raises(ProtocolError):
        NativeAdapter(client).answer(DecisionRequest("s", (NOUL,)))
