from __future__ import annotations

import struct
from pathlib import Path

import pytest

from decision_bench import gguf
from decision_bench.interface import (
    Answer,
    DecisionRequest,
    ProtocolError,
    Question,
    ask,
    check_probabilities,
)


def test_metadata_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "m.gguf"
    meta: dict[str, gguf.Value] = {
        "general.architecture": "llama",
        "llama.context_length": 4096,
        "x.flag": True,
        "x.temp": 0.5,
    }
    gguf.write_metadata(path, meta)
    assert gguf.read_metadata(path) == meta


def test_arrays_are_skipped_and_counted(tmp_path: Path) -> None:
    def s(text: str) -> bytes:
        return struct.pack("<Q", len(text)) + text.encode()

    body = b"GGUF" + struct.pack("<IQQ", 3, 0, 3)
    body += s("tokenizer.ggml.tokens") + struct.pack("<IIQ", 9, 8, 3) + s("a") + s("bc") + s("d")
    body += s("tokenizer.ggml.scores") + struct.pack("<IIQ", 9, 6, 2) + struct.pack("<ff", 1, 2)
    body += s("general.architecture") + struct.pack("<I", 8) + s("llama")
    path = tmp_path / "a.gguf"
    path.write_bytes(body)
    meta = gguf.read_metadata(path)
    assert meta["general.architecture"] == "llama"
    assert meta["tokenizer.ggml.tokens"] == "<array of 3>"
    assert meta["tokenizer.ggml.scores"] == "<array of 2>"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"GGML" + b"\0" * 20,
        b"GGUF" + struct.pack("<I", 9),
        b"GGUF" + struct.pack("<IQQ", 3, 0, 5),
    ],
)
def test_bad_headers_are_refused(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "bad.gguf"
    path.write_bytes(data)
    with pytest.raises(gguf.GGUFError):
        gguf.read_metadata(path)


def test_systemone_shape_follows_the_server_documentation() -> None:
    request = DecisionRequest(
        "text",
        (
            Question("route", "choice", "Which team?", ("billing", "shipping"), ("payments", None)),
            Question("urgency", "score", "How urgent?", ("low", "high")),
            Question("angry", "noul", "Angry?"),
        ),
    )
    assert request.to_systemone() == {
        "state": "text",
        "questions": {
            "route": {
                "type": "choice",
                "instructions": "Which team?",
                "criteria": {"billing": "payments", "shipping": None},
            },
            "urgency": {
                "type": "score",
                "instructions": "How urgent?",
                "criteria": ["low", "high"],
            },
            "angry": {"type": "noul", "instructions": "Angry?"},
        },
    }
    assert request.questions[1].answer_keys == ("0", "1")
    assert request.questions[2].answer_keys == ("true", "false")


@pytest.mark.parametrize(
    "bad",
    [
        lambda: Question("q", "choice", "?", ("one",)),
        lambda: Question("q", "choice", "?", ("a", "a")),
        lambda: Question("q", "score", "?", tuple("abcdefghijk")),
        lambda: Question("q", "noul", "?", ("x",)),
        lambda: DecisionRequest("s", ()),
    ],
)
def test_malformed_questions_are_refused(bad: object) -> None:
    with pytest.raises(ValueError):
        bad()  # type: ignore[operator]


@pytest.mark.parametrize(
    ("probs", "message"),
    [
        ({"true": 0.5}, "keys"),
        ({"true": 0.5, "maybe": 0.5}, "keys"),
        ({"true": 1.2, "false": -0.2}, "outside"),
        ({"true": "0.5", "false": 0.5}, "not a number"),
        ({"true": 0.5, "false": 0.6}, "sum"),
        ({"true": float("nan"), "false": 0.5}, "outside"),
    ],
)
def test_probabilities_are_validated(probs: dict[str, object], message: str) -> None:
    with pytest.raises(ProtocolError, match=message):
        check_probabilities(Question("q", "noul", "?"), probs)


def test_probabilities_in_another_order_are_taken_in_the_order_asked() -> None:
    out = check_probabilities(Question("q", "noul", "?"), {"false": 0.25, "true": 0.75})
    assert list(out.items()) == [("true", 0.75), ("false", 0.25)]


def test_ask_refuses_answers_to_other_questions() -> None:
    class Wrong:
        def answer(self, request: DecisionRequest) -> dict[str, Answer]:
            return {"other": Answer("other", "noul", {"true": 1.0, "false": 0.0})}

    with pytest.raises(ProtocolError):
        ask(Wrong(), DecisionRequest("s", (Question("q", "noul", "?"),)))
