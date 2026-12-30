"""A stand-in for llama-server, for unit tests on every platform. Not a model.

Started like the real program (`-m FILE --host ... --port ...` and the other flags). It reads
the model file's GGUF metadata to decide whether it is a native decision model. It answers
/health, /props, /v1/models, /tokenize, /apply-template, /completion and /v1/systemone with
deterministic numbers. Environment switches simulate faults:

  FAKE_CRASH=1          exit with status 3 before listening
  FAKE_HANG=1           listen, but /health never says ok
  FAKE_BUILD=text       the build reported by /props (default: the pinned build)
  FAKE_GRAMMAR_SHIFT=1  n_probs values are taken after the grammar (renormalised over codes)
  FAKE_SAMPLER_SHIFT=1  n_probs values depend on the temperature
  FAKE_NOISE=x          add random noise of size x to the logits of every request
  FAKE_SPACE_SPLIT=1    a letter after a space is two tokens
  FAKE_MULTI_CODE=C     the letter C is two tokens
  FAKE_THINK=1          the template leaves a <think> block open even with thinking off
  FAKE_ARGV_LOG=path    write the command line to this file (JSON)
  FAKE_ENV_LOG=path     write the working folder and the LLAMA_/GGML_ variables seen (JSON)
  FAKE_NO_REUSE=1       the cache is never reused (counted in /metrics)
  FAKE_FIRST_GOOD=1     the model favours the first option (default; 0 favours the last)
  FAKE_NO_TOP_K=1       the sampler settings are ignored (post-sampling list not cut to top-k)
  FAKE_EMPTY_FIRST=1    the first written token is empty
  FAKE_SORTED_CHOICE=1  /v1/systemone gives the options of a choice sorted by key (as clef does)
  FAKE_DUPLICATE_KEY=1  /v1/systemone names one probability key twice in its JSON text
  FAKE_DIE_AFTER=n      the process exits at the (n+1)-th request for answers, without replying
  FAKE_ERROR_AT=a,b     the a-th, b-th ... request for answers gets an HTTP 500 (server lives)
  FAKE_SLOW_AT=a,b      the a-th, b-th ... request for answers is answered after 1.5 s
  FAKE_BAD_TOKENIZE=1   /tokenize answers without a list of tokens
  FAKE_PLACEMENT=x      what the clean stop reports as memory breakdown: "processor" (default,
                        main memory only), "chip" (most weights on a device, some in main
                        memory), "none" (no breakdown written), "plan-only" (only the startup
                        plan, which says chip, and nothing at the stop)
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import signal
import socketserver
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from decision_bench import gguf

N_VOCAB = 512
SPACE_BASE = 300  # " X" is token SPACE_BASE + ord(X) when one token


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


class Model:
    def __init__(self, path: Path) -> None:
        meta = gguf.read_metadata(path)
        arch = str(meta.get("general.architecture", ""))
        self.native = isinstance(meta.get(f"{arch}.decision.type"), str)
        self.noise = float(env("FAKE_NOISE", "0") or 0)

    # --- tokens ---

    def tokenize(self, text: str) -> list[int]:
        out: list[int] = []
        i = 0
        while i < len(text):
            ch = text[i]
            if (
                ch == " "
                and i + 1 < len(text)
                and text[i + 1].isupper()
                and env("FAKE_SPACE_SPLIT") != "1"
            ):
                out.append(SPACE_BASE + ord(text[i + 1]))
                i += 2
                continue
            if ch == env("FAKE_MULTI_CODE"):
                out += [ord(ch), ord(ch)]
            else:
                out.append(ord(ch) % 256)
            i += 1
        return out

    def piece(self, token: int) -> str:
        if token >= SPACE_BASE:
            return " " + chr(token - SPACE_BASE)
        return chr(token)

    # --- logits ---

    def logits(self, prompt: str) -> list[float]:
        seed = int.from_bytes(hashlib.sha256(prompt.encode()).digest()[:8], "little")
        rng = random.Random(seed)
        values = [rng.uniform(-4.0, -1.0) for _ in range(N_VOCAB)]
        first_good = env("FAKE_FIRST_GOOD", "1") == "1"
        for i in range(26):
            boost = 9.0 - 3.0 * i if first_good else 9.0 - 3.0 * (25 - i)
            values[ord("A") + i] = boost
            values[SPACE_BASE + ord("A") + i] = boost - 2.0
        if self.noise:
            noise = random.Random()
            values = [v + noise.uniform(-self.noise, self.noise) for v in values]
        return values


def softmax(values: dict[int, float]) -> dict[int, float]:
    top = max(values.values())
    exps = {k: math.exp(v - top) for k, v in values.items()}
    total = sum(exps.values())
    return {k: v / total for k, v in exps.items()}


def grammar_codes(grammar: str) -> list[str]:
    return [part.strip().strip('"') for part in grammar.split("::=", 1)[1].split("|")]


class Handler(BaseHTTPRequestHandler):
    answered = 0  # requests for answers so far (FAKE_DIE_AFTER)
    model: Model
    caching = True  # the server's own switch
    native_cache = False  # --cache-ram given
    last_prompt = ""
    processed = 0
    cached = 0

    def count(self, prompt: str, cache_request: bool) -> None:
        cls = type(self)
        allowed = cls.caching and cache_request and (cls.native_cache or not self.model.native)
        if allowed and prompt == cls.last_prompt and env("FAKE_NO_REUSE") != "1":
            cls.cached += len(prompt)
        else:
            cls.processed += len(prompt)
        cls.last_prompt = prompt

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def address_string(self) -> str:
        return "local"

    def reply(self, status: int, body: Any) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/health":
            if env("FAKE_HANG") == "1":
                self.reply(503, {"error": {"message": "Loading model"}})
            else:
                self.reply(200, {"status": "ok"})
        elif self.path == "/props":
            self.reply(200, {"build_info": env("FAKE_BUILD", "b13559-6a72ead8"), "total_slots": 1})
        elif self.path == "/metrics":
            text = (
                f"llamacpp:prompt_tokens_total {type(self).processed}\n"
                f"llamacpp:prompt_tokens_cached_total {type(self).cached}\n"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(text)))
            self.end_headers()
            self.wfile.write(text)
        elif self.path == "/v1/models":
            modalities = ["decisions"] if self.model.native else ["text"]
            self.reply(
                200,
                {
                    "object": "list",
                    "data": [
                        {
                            "id": "fake",
                            "architecture": {
                                "input_modalities": ["text"],
                                "output_modalities": modalities,
                            },
                            "meta": {"n_vocab": N_VOCAB},
                        }
                    ],
                },
            )
        else:
            self.reply(404, {"error": {"message": "not found"}})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path in ("/completion", "/v1/systemone"):
            Handler.answered += 1
            if env("FAKE_DIE_AFTER") and Handler.answered > int(env("FAKE_DIE_AFTER", "0") or 0):
                os._exit(4)
            if str(Handler.answered) in (env("FAKE_ERROR_AT", "") or "").split(","):
                self.reply(500, {"error": {"message": "busy"}})
                return
            if str(Handler.answered) in env("FAKE_SLOW_AT").split(","):
                time.sleep(1.5)
        if self.path == "/tokenize":
            if os.environ.get("FAKE_BAD_TOKENIZE"):
                self.reply(200, {"tokens": "none"})
                return
            self.reply(200, {"tokens": self.model.tokenize(body["content"])})
        elif self.path == "/apply-template":
            content = body["messages"][-1]["content"]
            thinking = body.get("chat_template_kwargs", {}).get("enable_thinking", True)
            prompt = f"<user>{content}<assistant>"
            if thinking or env("FAKE_THINK") == "1":
                prompt += "<think>\n"
            self.reply(200, {"prompt": prompt})
        elif self.path == "/completion":
            self.completion(body)
        elif self.path == "/v1/systemone":
            self.systemone(body)
        else:
            self.reply(404, {"error": {"message": "not found"}})

    def completion(self, body: dict[str, Any]) -> None:
        if self.model.native:
            self.reply(501, {"error": {"message": "decision model"}})
            return
        self.count(body["prompt"], bool(body.get("cache_prompt", True)))
        logits = dict(enumerate(self.model.logits(body["prompt"])))
        allowed: set[int] | None = None
        if body.get("grammar"):
            allowed = {ord(c) for c in grammar_codes(body["grammar"])}
        temperature = float(body.get("temperature", 0.8))
        if env("FAKE_SAMPLER_SHIFT") == "1" and temperature > 0:
            logits = {k: v / temperature / 1.5 for k, v in logits.items()}
        probs = softmax(logits)
        if allowed is not None and env("FAKE_GRAMMAR_SHIFT") == "1":
            probs = softmax({k: v for k, v in logits.items() if k in allowed})
        n_probs = int(body.get("n_probs", 0))
        if allowed is not None:
            chosen = max(allowed, key=lambda k: logits[k])
        else:
            chosen = max(logits, key=lambda k: logits[k])
        ranked = sorted(probs, key=lambda k: -probs[k])[:n_probs]
        if body.get("post_sampling_probs"):
            pool = {k: logits[k] for k in (allowed or set(logits))}
            top_k = int(body.get("top_k", 0))
            if temperature > 0 and top_k > 0 and env("FAKE_NO_TOP_K") != "1":
                pool = dict(sorted(pool.items(), key=lambda kv: -kv[1])[:top_k])
            post = softmax(pool)
            ranked_post = sorted(post, key=lambda k: -post[k])[:n_probs]
            entry: dict[str, Any] = {
                "id": chosen,
                "token": self.model.piece(chosen),
                "prob": post[chosen],
                "top_probs": [
                    {"id": k, "token": self.model.piece(k), "prob": post[k]} for k in ranked_post
                ],
            }
        else:
            entry = {
                "id": chosen,
                "token": self.model.piece(chosen),
                "logprob": math.log(probs[chosen]),
                "top_logprobs": [
                    {"id": k, "token": self.model.piece(k), "logprob": math.log(probs[k])}
                    for k in ranked
                ],
            }
        self.reply(
            200,
            {
                "content": "" if env("FAKE_EMPTY_FIRST") == "1" else self.model.piece(chosen),
                "completion_probabilities": [entry],
                "stop": True,
            },
        )

    def systemone(self, body: dict[str, Any]) -> None:
        if not self.model.native:
            self.reply(501, {"error": {"message": "not a decision model"}})
            return
        self.count(json.dumps(body, sort_keys=True), True)
        answers = {}
        for qid, q in body["questions"].items():
            jitter = 0.0
            if self.model.noise:
                jitter = random.uniform(-self.model.noise, self.model.noise)
            first_good = env("FAKE_FIRST_GOOD", "1") == "1"
            if q["type"] == "noul":
                answers[qid] = {"type": "noul", "noul": 0.8 + jitter if first_good else 0.2}
                continue
            options = (
                list(q["criteria"])
                if q["type"] == "choice"
                else [str(i) for i in range(len(q["criteria"]))]
            )
            order = range(len(options)) if first_good else range(len(options) - 1, -1, -1)
            weights = {
                opt: math.exp(-1.5 * rank + jitter)
                for opt, rank in zip(options, order, strict=True)
            }
            total = sum(weights.values())
            probs = {k: v / total for k, v in weights.items()}
            if q["type"] == "choice" and env("FAKE_SORTED_CHOICE") == "1":
                probs = dict(sorted(probs.items()))
            top = max(probs, key=lambda k: probs[k])
            answers[qid] = {
                "type": q["type"],
                "probabilities": probs,
                "confidence": 0.5,
                q["type"]: top,
            }
        reply = {
            "model": "fake",
            "answers": answers,
            "usage": {"input_tokens": 10, "output_tokens": 0},
        }
        if env("FAKE_DUPLICATE_KEY") == "1":
            # json.dumps cannot write a key twice: patch the text of the first probabilities
            text = json.dumps(reply)
            at = text.index('"probabilities": {') + len('"probabilities": {')
            key_end = text.index(",", at)
            text = text[:at] + text[at:key_end] + ", " + text[at:]
            data = text.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.reply(200, reply)


def main(argv: list[str]) -> int:
    if env("FAKE_ARGV_LOG"):
        Path(env("FAKE_ARGV_LOG")).write_text(json.dumps(argv), encoding="utf-8")
    if env("FAKE_ENV_LOG"):
        seen = sorted(k for k in os.environ if k.upper().startswith(("LLAMA_", "GGML_")))
        Path(env("FAKE_ENV_LOG")).write_text(
            json.dumps({"cwd": os.getcwd(), "variables": seen}), encoding="utf-8"
        )
    if env("FAKE_CRASH") == "1":
        print("fake: crashing as asked", flush=True)
        return 3
    model_path = Path(argv[argv.index("-m") + 1])
    Handler.model = Model(model_path)
    Handler.caching = "--no-cache-prompt" not in argv
    Handler.native_cache = "--cache-ram" in argv
    host = argv[argv.index("--host") + 1]
    server: socketserver.BaseServer
    if host.endswith(".sock"):
        # absent on Windows, where the tool never uses a socket
        unix_server: Any = getattr(socketserver, "ThreadingUnixStreamServer")  # noqa: B009
        server = unix_server(host, Handler)
    else:
        port = int(argv[argv.index("--port") + 1])
        server = ThreadingHTTPServer((host, port), Handler)
    placement = env("FAKE_PLACEMENT", "processor")
    if placement in ("chip", "plan-only"):
        # llama-server also writes a breakdown while it sizes the model at its start (a plan)
        _write_breakdown("chip")

    def clean_stop(signum: int, frame: Any) -> None:
        # what llama-server does on an interrupt: stop, write the final breakdown, exit 0
        if placement in ("processor", "chip"):
            _write_breakdown(placement)
        os._exit(0)

    signal.signal(signal.SIGTERM, clean_stop)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(getattr(signal, "SIGBREAK"), clean_stop)  # noqa: B009 - Windows only
    print(json.dumps({"type": "log", "level": "info", "msg": "fake: listening"}), flush=True)
    server.serve_forever()
    return 0


def _write_breakdown(placement: str) -> None:
    host = {"kind": "host", "name": "Host", "self": 120, "model": 100, "context": 10, "compute": 10}
    rows: list[dict[str, Any]] = [host]
    if placement == "chip":
        rows.insert(
            0,
            {
                "kind": "device",
                "name": "Vulkan0",
                "description": "Invented Chip",
                "total": 8000,
                "free": 6000,
                "self": 950,
                "model": 900,
                "context": 30,
                "compute": 20,
                "unaccounted": 0,
            },
        )
    else:
        host["model"] = 1000
    event = {"type": "fit_memory_breakdown", "data": {"unit": "MiB", "rows": rows}}
    sys.stdout.write(json.dumps(event) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
