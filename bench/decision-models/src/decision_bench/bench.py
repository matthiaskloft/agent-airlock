"""One benchmark run: one model file, one pack, every chosen instance asked twice.

The server is started once with the sheet's settings (prompt caching on for an ordinary model,
whose nine questions share the table at the start of the prompt; a native model gets all nine
in one request). Before an instance is asked, its prompt is measured with the server's own
tokenizer: if it does not fit the model's context (for a native model: one physical batch, as
its sheet asks), it is **not asked** and is reported as such. Nothing is cut short.

Every instance is asked `repeats` times, in separate passes, each pass in its own seeded random
order, so that a repeat is not the request just before it.
"""

from __future__ import annotations

import datetime as dt
import platform
import random
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict
from typing import Any

from decision_bench import __version__, baseline
from decision_bench.adapter_ordinary import Scoring
from decision_bench.checks import (
    Settings,
    backend_facts,
    executable_identity,
    make_adapter,
    server_settings,
)
from decision_bench.interface import DecisionRequest, ProtocolError, ask
from decision_bench.pack import Item, Pack
from decision_bench.prompt import render_state
from decision_bench.questions import (
    HOLD_AT,
    LOOK_AT,
    QUESTIONS_VERSION,
    grade_only,
    kit_grade,
    question_set,
)
from decision_bench.scenario.leaks import TYPES
from decision_bench.score import score
from decision_bench.server import ServerError, running_server

# Room left for what the server adds around the state: the native decision prompt (its own
# template and the nine questions) or, for adapter b, the chat template, one question and its
# options. Measured on the tiny models is far less; this is a margin, not a measurement.
NATIVE_MARGIN = 512
ORDINARY_MARGIN = 256
Progress = Callable[[str], None]


def token_count(server_client: Any, text: str) -> int:
    data = server_client.post("/tokenize", {"content": text, "add_special": True})
    tokens = data.get("tokens") if isinstance(data, dict) else None
    if not isinstance(tokens, list):
        raise ProtocolError("/tokenize: no token list in the answer")
    return len(tokens)


def fit_limit(s: Settings) -> int:
    spec = s.sheet.server
    if s.sheet.kind == "native":
        return min(spec.context, spec.ubatch) - NATIVE_MARGIN
    return spec.context - ORDINARY_MARGIN


def run_bench(
    s: Settings,
    pack: Pack,
    items: Sequence[Item],
    *,
    repeats: int = 2,
    order_seed: int = 1,
    look_at: float = LOOK_AT,
    hold_at: float = HOLD_AT,
    progress: Progress | None = None,
) -> dict[str, Any]:
    say = progress or (lambda _text: None)
    started = dt.datetime.now(dt.UTC)
    questions = question_set(pack.mask_below)
    identity = executable_identity(s)
    ordinary = s.sheet.kind == "ordinary"
    records: dict[str, dict[str, Any]] = {}
    for item in items:
        records[item.id] = {
            "id": item.id,
            "group": item.group,
            "type": item.type,
            "role": item.role,
            "truth": item.truth,
            "expected_yes": list(item.expected_yes),
            "status": "not_asked",
            "tokens": None,
            "answers": [],
            "grades": [],
            "grades_only": [],
            "seconds": [],
            "validity": [],
            "baseline": baseline.evaluate(item.table, pack.mask_below).to_json(),
        }
    states = {i.id: render_state(i.table, pack.mask_below, pack.min_units) for i in items}
    limit = fit_limit(s)
    server_info: dict[str, Any] = {}
    failure = ""
    try:
        with running_server(
            s.command,
            server_settings(s, cache_prompt=ordinary),
            s.out_dir / "logs" / s.run_name / "server.log",
            start_timeout=s.start_timeout,
            use_socket=s.use_socket,
        ) as server:
            server_info = {
                "build_reported": server.build_info,
                "endpoint": server.endpoint.describe(),
                "argv": list(server.argv[len(s.command) :]),
            }
            adapter = make_adapter(s, server, Scoring(cache_prompt=True) if ordinary else None)
            fitting = []
            for item in items:
                n = token_count(server.client, states[item.id])
                records[item.id]["tokens"] = n
                if n > limit:
                    records[item.id]["status"] = "too_long"
                else:
                    fitting.append(item)
            say(
                f"{len(fitting)} of {len(items)} tables fit (at most {limit} tokens of table); "
                f"asking each {repeats} times."
            )
            rng = random.Random(order_seed)
            for rep in range(repeats):
                order = list(fitting)
                rng.shuffle(order)
                for n, item in enumerate(order, start=1):
                    record = records[item.id]
                    if record["status"] == "error":
                        continue
                    request = DecisionRequest(states[item.id], questions)
                    t0 = time.monotonic()
                    try:
                        answers = ask(adapter, request)
                    except (ProtocolError, ServerError) as err:
                        record["status"] = "error"
                        record["error"] = f"{type(err).__name__}: {err}"
                        continue
                    record["seconds"].append(time.monotonic() - t0)
                    probs = {q: dict(a.probabilities) for q, a in answers.items()}
                    record["answers"].append(probs)
                    record["grades"].append(kit_grade(probs, look_at, hold_at))
                    record["grades_only"].append(grade_only(probs))
                    record["validity"].append(
                        min(
                            (a.validity for a in answers.values() if a.validity is not None),
                            default=None,
                        )
                    )
                    if rep == repeats - 1:
                        record["status"] = "answered"
                    if n % 10 == 0 or n == len(order):
                        say(f"pass {rep + 1} of {repeats}: {n} of {len(order)} tables")
    except ServerError as err:
        failure = f"ServerError: {err}"
    for record in records.values():
        if record["status"] == "answered":
            record["grade"] = record["grades"][0]
            record["grade_only"] = record["grades_only"][0]
        elif record["status"] == "not_asked" and failure:
            record["status"] = "error"
            record["error"] = failure
    finished = dt.datetime.now(dt.UTC)
    chosen_types = [t for t in TYPES if any(i.type == t for i in items)]
    record_list = [records[i.id] for i in items]
    sheet = s.sheet
    return {
        "kind": "decision-bench benchmark",
        "facts": {
            "tool_version": __version__,
            "label": s.label,
            "started": started.isoformat(timespec="seconds"),
            "finished": finished.isoformat(timespec="seconds"),
            "machine": f"{platform.system()} {platform.machine()}",
            "sheet": {
                "name": sheet.name,
                "repository": sheet.repository,
                "commit": sheet.commit,
                "file": sheet.file,
                "sha256": sheet.sha256,
                "quantisation": sheet.quantisation,
                "kind": sheet.kind,
                "test_only": sheet.test_only,
                "licence": sheet.licence,
                "licence_use": sheet.licence_use,
                "server": asdict(sheet.server),
            },
            "pinned_build": {"tag": s.runtime.tag, "commit": s.runtime.commit},
            "server_executable": {
                k: identity[k] for k in ("program", "build_fingerprint", "pinned_archive")
            },
            "server": server_info,
            "backend": backend_facts(s, identity),
            "threads": "build default" if s.threads is None else s.threads,
            "pack": {
                "name": pack.name,
                "sha256": pack.sha256,
                "seed": pack.seed,
                "made_by": pack.made_by,
                "mask_below": pack.mask_below,
                "min_units": pack.min_units,
            },
            "questions": QUESTIONS_VERSION,
            "look_at": look_at,
            "hold_at": hold_at,
            "repeats": repeats,
            "order_seed": order_seed,
            "fit_limit_tokens": limit,
            "types": chosen_types,
            "failure": failure,
        },
        "records": record_list,
        "scores": score(record_list, chosen_types),
    }
