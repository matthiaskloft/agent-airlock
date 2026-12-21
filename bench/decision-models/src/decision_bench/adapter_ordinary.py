"""Adapter (b): ordinary instruct models, through `POST /completion`.

One question per request. The prompt is rendered with the model's own chat template by the
server (`/apply-template`, thinking switched off), the options are listed under single-token
letter codes (A, B, C, ...), and the model is asked for one token (`n_predict` 1). The
probabilities are the server's `n_probs` values, which the server computes as a plain softmax
of the logits before any sampler or grammar (code reading; measured by the checks). They are
summed per code (the bare letter and, where it is one token too, the letter after a space),
renormalised over the allowed codes, and the mass that fell on allowed codes is reported as
the answer's **validity**.
"""

from __future__ import annotations

import math
import string
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from decision_bench.interface import (
    Answer,
    DecisionRequest,
    ProtocolError,
    Question,
    check_probabilities,
)
from decision_bench.server import Client

CODES = string.ascii_uppercase
# The wording, in the user message and as a system message. Chosen by validity (the share of
# probability on the letters) on Qwen3 0.6B in CI's prompt-variant run: the earlier wording,
# "Answer with the letter of one option only." in the user message alone, put a mean of 0.49
# on the letters (lowest 0.00016); this one 1.000 (lowest 0.999).
INSTRUCTION = "Reply with the letter of one option. Write only that one letter, nothing else."
EARLIER_INSTRUCTION = "Answer with the letter of one option only."
START_N_PROBS = 64
# Below this share of probability on the allowed codes an answer is refused: the renormalised
# numbers would rest on too little. The checks set it to 0 and grade the share themselves.
MIN_VALIDITY = 0.5


@dataclass(frozen=True)
class CodeTokens:
    code: str
    bare: tuple[int, ...]
    spaced: tuple[int, ...]

    @property
    def single(self) -> bool:
        return len(self.bare) == 1

    @property
    def ids(self) -> tuple[int, ...]:
        """The single-token ids that stand for this code (bare first)."""
        out = list(self.bare) if len(self.bare) == 1 else []
        if len(self.spaced) == 1 and self.spaced[0] not in out:
            out.append(self.spaced[0])
        return tuple(out)


@dataclass(frozen=True)
class PromptStyle:
    """How adapter b words the request. The default is the one the checks use."""

    name: str = "default"
    instruction: str = INSTRUCTION
    system: str | None = INSTRUCTION  # a system message, or None for none
    # text put after the rendered prompt, as the start of the model's answer; the code is then
    # read at the token after it (the letter after a space counts too)
    prefill: str = ""


DEFAULT_STYLE = PromptStyle()


@dataclass(frozen=True)
class Scoring:
    grammar: bool = False
    cache_prompt: bool = False
    sampler: Literal["greedy", "sampling"] = "greedy"
    post_sampling: bool = False


@dataclass(frozen=True)
class TokenProbs:
    probs: dict[int, float]  # token id -> probability as the server reports it
    content: str  # the generated token's text
    n_probs: int  # how many top tokens were asked for


def option_lines(question: Question) -> list[tuple[str, str, str]]:
    """(code, answer key, line text) per option."""
    if question.type == "noul":
        labels = [("true", "yes"), ("false", "no")]
        if question.no_first:
            labels.reverse()
    elif question.type == "score":
        labels = [(str(i), level) for i, level in enumerate(question.options)]
    else:
        descriptions = question.descriptions or tuple(None for _ in question.options)
        labels = [
            (option, option.replace("_", " ") + (f": {desc}" if desc else ""))
            for option, desc in zip(question.options, descriptions, strict=True)
        ]
    if len(labels) > len(CODES):
        raise ProtocolError(f"{question.id}: more options than letter codes")
    return [(CODES[i], key, f"{CODES[i]}) {text}") for i, (key, text) in enumerate(labels)]


def user_message(state: str, question: Question, style: PromptStyle = DEFAULT_STYLE) -> str:
    lines = [state, "", f"Question: {question.instructions}", "Options:"]
    lines += [line for _code, _key, line in option_lines(question)]
    lines += ["", style.instruction]
    return "\n".join(lines)


def grammar_for(codes: Sequence[str]) -> str:
    return "root ::= " + " | ".join(f'"{code}"' for code in codes)


def parse_top_probs(data: Any) -> tuple[dict[int, float], str]:
    """Read the first generated position's top tokens from a /completion answer."""
    if not isinstance(data, dict):
        raise ProtocolError("/completion: the answer is not an object")
    positions = data.get("completion_probabilities", data.get("probs"))
    if not isinstance(positions, list) or not positions or not isinstance(positions[0], dict):
        raise ProtocolError("/completion: no token probabilities in the answer")
    first = positions[0]
    content = data.get("content")
    if not isinstance(content, str):
        raise ProtocolError("/completion: no content in the answer")
    probs: dict[int, float] = {}
    if isinstance(first.get("top_logprobs"), list):
        for item in first["top_logprobs"]:
            token, logprob = item.get("id"), item.get("logprob")
            if not isinstance(token, int):
                raise ProtocolError("/completion: a top token has no id")
            # A logprob the server could not write as a number (-inf) is probability 0.
            probs[token] = math.exp(logprob) if isinstance(logprob, int | float) else 0.0
    elif isinstance(first.get("top_probs"), list):
        for item in first["top_probs"]:
            token, prob = item.get("id"), item.get("prob")
            if not isinstance(token, int) or not isinstance(prob, int | float):
                raise ProtocolError("/completion: a top token has no id or probability")
            probs[token] = float(prob)
    else:
        raise ProtocolError("/completion: no top tokens in the answer")
    return probs, content


class OrdinaryAdapter:
    def __init__(
        self,
        client: Client,
        n_vocab: int,
        seed: int = 42,
        default: Scoring | None = None,
        min_validity: float = MIN_VALIDITY,
        style: PromptStyle = DEFAULT_STYLE,
    ) -> None:
        self.style = style
        self.client = client
        self.min_validity = min_validity
        self.n_vocab = n_vocab
        self.seed = seed
        self.default = default or Scoring()
        self._tokens: dict[str, CodeTokens] = {}

    # --- pieces the checks use on their own ---

    def tokenize(self, text: str) -> tuple[int, ...]:
        data = self.client.post(
            "/tokenize", {"content": text, "add_special": False, "parse_special": False}
        )
        tokens = data.get("tokens") if isinstance(data, dict) else None
        if not isinstance(tokens, list) or not all(isinstance(t, int) for t in tokens):
            raise ProtocolError("/tokenize: no token list in the answer")
        return tuple(tokens)

    def code_tokens(self, code: str) -> CodeTokens:
        if code not in self._tokens:
            self._tokens[code] = CodeTokens(code, self.tokenize(code), self.tokenize(" " + code))
        return self._tokens[code]

    def render(self, state: str, question: Question, *, thinking: bool = False) -> str:
        messages = []
        if self.style.system is not None:
            messages.append({"role": "system", "content": self.style.system})
        messages.append({"role": "user", "content": user_message(state, question, self.style)})
        data = self.client.post(
            "/apply-template",
            {"messages": messages, "chat_template_kwargs": {"enable_thinking": thinking}},
        )
        prompt = data.get("prompt") if isinstance(data, dict) else None
        if not isinstance(prompt, str) or not prompt:
            raise ProtocolError("/apply-template: no prompt in the answer")
        return prompt + self.style.prefill

    def token_probs(
        self,
        prompt: str,
        needed: Iterable[int],
        scoring: Scoring,
        codes: Sequence[str],
        n_probs: int | None = None,
    ) -> TokenProbs:
        """Ask for one token; widen n_probs until every needed id is among the reported.

        With `n_probs` given, ask exactly that many once (for comparisons on equal terms).
        """
        needed_ids = set(needed)
        fixed = n_probs is not None
        if n_probs is None:
            n_probs = min(max(START_N_PROBS, 4 * len(needed_ids)), self.n_vocab)
        while True:
            body: dict[str, Any] = {
                "prompt": prompt,
                "n_predict": 1,
                "n_probs": n_probs,
                "seed": self.seed,
                "cache_prompt": scoring.cache_prompt,
                "stream": False,
                "post_sampling_probs": scoring.post_sampling,
            }
            if scoring.sampler == "greedy":
                body["temperature"] = -1.0
            else:
                body.update({"temperature": 1.0, "top_k": 40, "top_p": 0.9, "min_p": 0.05})
            if scoring.grammar:
                body["grammar"] = grammar_for(codes)
            probs, content = parse_top_probs(self.client.post("/completion", body))
            if (
                fixed
                or scoring.post_sampling
                or needed_ids <= set(probs)
                or n_probs >= self.n_vocab
            ):
                return TokenProbs(probs, content, n_probs)
            n_probs = min(n_probs * 4, self.n_vocab)

    # --- the adapter ---

    def score(
        self,
        state: str,
        question: Question,
        scoring: Scoring | None = None,
        prompt: str | None = None,
    ) -> Answer:
        scoring = scoring or self.default
        lines = option_lines(question)
        codes = [code for code, _key, _line in lines]
        tokens = [self.code_tokens(code) for code in codes]
        for item in tokens:
            if not item.single:
                raise ProtocolError(
                    f"{question.id}: code {item.code} is not one token for this model"
                )
        if prompt is None:
            prompt = self.render(state, question)
        needed = [token for item in tokens for token in item.ids]
        result = self.token_probs(prompt, needed, scoring, codes)
        mass = {
            key: sum(result.probs.get(token, 0.0) for token in item.ids)
            for (_code, key, _line), item in zip(lines, tokens, strict=True)
        }
        validity = sum(mass.values())
        if not validity > 0.0:
            raise ProtocolError(f"{question.id}: no probability on any allowed code")
        if validity < self.min_validity:
            raise ProtocolError(
                f"{question.id}: only {validity:.3g} of the probability is on the allowed codes "
                f"(at least {self.min_validity:g} needed)"
            )
        probabilities = check_probabilities(
            question, {key: value / validity for key, value in mass.items()}
        )
        return Answer(
            question=question.id,
            type=question.type,
            probabilities=probabilities,
            validity=validity,
            detail={"n_probs": result.n_probs, "generated": result.content},
        )

    def answer(self, request: DecisionRequest) -> dict[str, Answer]:
        return {q.id: self.score(request.state, q) for q in request.questions}
