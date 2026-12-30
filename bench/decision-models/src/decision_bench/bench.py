"""One benchmark run: one model file, one pack, every chosen instance asked once or more.

The server is started once with the sheet's settings (prompt caching on for an ordinary model,
whose questions share the table at the start of the prompt; a native model gets them all
in one request). Before an instance is asked, its prompt is measured with the server's own
tokenizer: if it does not fit the model's context (for a native model: one physical batch, as
its sheet asks), it is **not asked** and is reported as such. Nothing is cut short.

**Option order.** Every ask offers the options either as written (yes before no, pass before
look before hold) or reversed. Within each leak type and role, half of the tables get the
reversed order on their first ask, and every further ask flips the order of the one before.
So a model's lean to the first option cannot raise its score, a one-ask run is balanced, and
the second ask tells whether the grade holds when the options are turned round. (A native
model's yes/no answer has no order to turn round; its grade question does.)

**Requests.** A wording is one request per ask, or (`reworded-mixed`) two, with the answers
taken from both (`questions.take_answers`). Both prompts must fit, and if one request fails,
the whole ask failed.

**Asks.** Every instance has one slot per ask. The first ask is the one scored; later asks
only measure whether the grade holds. A request that fails is recorded in its slot and counts
against the model; it does not wipe the other asks.

**A server that dies** is not a failed request: the run stops there, keeps everything so far
in the partial file and says it stopped early. The table that was being asked is asked again
when the run goes on.

**Going on.** Every few asks (and when it stops) the answers so far are written to a partial
file, with a report of what is scored so far. Started again with that file, a run asks only
the slots still empty, and those whose request failed because of the server (not because of
the model's answer). It refuses a partial file made by another tool version, model file,
sheet, server program, pack, set of tables, questions or prompt, or other options.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import platform
import random
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from decision_bench import __version__, baseline, exact_checks
from decision_bench.adapter_ordinary import MIN_VALIDITY, Scoring
from decision_bench.checks import (
    Settings,
    backend_facts,
    executable_identity,
    make_adapter,
    server_settings,
    unpinned_refusal,
)
from decision_bench.interface import Answer, DecisionRequest, ProtocolError, ask
from decision_bench.pack import Item, Pack
from decision_bench.questions import (
    HOLD_AT,
    KIT_WORDING,
    LOOK_AT,
    WORDINGS,
    fold_parts,
    grade_only,
    kit_grade,
    question_set,
    requests_of,
    take_answers,
)
from decision_bench.scenario.leaks import TYPES, can_be_seen
from decision_bench.scenario.table import MASKED
from decision_bench.score import score, shown_hash, surface
from decision_bench.server import REQUEST_TIMEOUT, ServerError, running_server
from decision_bench.sheet import VerifyError, require_verified

# Room left for what the server adds around the state: the native decision prompt (its own
# template and the questions) or, for adapter b, the chat template, one question and its
# options. Measured on the tiny models is far less; this is a margin, not a measurement.
NATIVE_MARGIN = 512
REWORDED_NATIVE_MARGIN = 1024  # more and longer questions in the one request
ORDINARY_MARGIN = 256
ORDER_SCHEME = "balanced-alternating-v1"
CHECKPOINT_EVERY = 10
RETRY_PAUSE = 10.0  # seconds before failed requests are asked again
PARTIAL_KIND = "decision-bench benchmark (partial)"
Progress = Callable[[str], None]
Checkpoint = Callable[[dict[str, Any]], None]


class ResumeError(ValueError):
    """A partial file that does not belong to this run."""


def token_count(server_client: Any, text: str) -> int:
    data = server_client.post("/tokenize", {"content": text, "add_special": True})
    tokens = data.get("tokens") if isinstance(data, dict) else None
    if not isinstance(tokens, list):
        raise ProtocolError("/tokenize: no token list in the answer")
    return len(tokens)


def fit_limit(s: Settings, wording: str = KIT_WORDING) -> int:
    spec = s.sheet.server
    if s.sheet.kind == "native":
        margin = NATIVE_MARGIN if wording == KIT_WORDING else REWORDED_NATIVE_MARGIN
        return min(spec.context, spec.ubatch) - margin
    return spec.context - ORDINARY_MARGIN


def order_plan(items: Sequence[Item], repeats: int) -> dict[str, list[bool]]:
    """Per instance, whether each ask offers the options reversed: within a type and role, by
    group, every second table starts reversed, and every ask flips the order of the one
    before."""
    plan: dict[str, list[bool]] = {}
    by_kind: dict[tuple[str, str], list[Item]] = {}
    for item in items:
        by_kind.setdefault((item.type, item.role), []).append(item)
    for (kind, _role), members in by_kind.items():
        start = TYPES.index(kind) % 2  # types alternate too, so an odd count stays balanced
        for n, item in enumerate(sorted(members, key=lambda i: i.group)):
            plan[item.id] = [(n + start + k) % 2 == 1 for k in range(repeats)]
    return plan


def _new_record(
    item: Item, mask_below: int, min_units: int, reversed_plan: list[bool], state: str
) -> dict[str, Any]:
    return {
        "id": item.id,
        "group": item.group,
        "type": item.type,
        "role": item.role,
        "truth": item.truth,
        "seen": can_be_seen(item.type, item.role),
        "expected_yes": list(item.expected_yes),
        "has_masked": any(cell == MASKED for row in item.table.rows for cell in row),
        "surface": surface(state),
        "shown": shown_hash(state),
        "status": "not_asked",
        "tokens": None,
        "reversed": reversed_plan,
        "asks": [None] * len(reversed_plan),
        "baseline": baseline.evaluate(item.table, mask_below).to_json(),
        "exact": exact_checks.evaluate(item.table, mask_below, min_units).to_json(),
    }


def code_hash() -> str:
    """A hash of this tool's own source files: the adapters' instructions and system text,
    the margins, the grade rule and everything else that shapes a prompt or a score."""
    folder = Path(__file__).resolve().parent
    digest = hashlib.sha256()
    for path in sorted(folder.rglob("*.py")):
        digest.update(path.relative_to(folder).as_posix().encode("utf-8") + b"\0")
        digest.update(path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return digest.hexdigest()


def fingerprint(
    s: Settings,
    pack: Pack,
    items: Sequence[Item],
    states: Mapping[str, Mapping[str, str]],
    identity: Mapping[str, Any],
    run: Mapping[str, Any],
    wording: str = KIT_WORDING,
) -> dict[str, Any]:
    """Everything that shapes an answer, part by part, so that a partial file of another run
    is refused with the part that differs. `states`: per request name, each instance's table
    as that request shows it."""
    prompts = hashlib.sha256()
    for sent in requests_of(wording):
        for item in items:
            prompts.update(states[sent.name][item.id].encode("utf-8") + b"\0")
        for reverse in (False, True):
            for q in question_set(pack.mask_below, reverse, sent.wording, pack.units):
                prompts.update(json.dumps(asdict(q), sort_keys=True).encode("utf-8"))
    return {
        "set of tables": [i.id for i in items],
        "tool version": __version__,
        "tool code": code_hash(),
        "machine": f"{platform.system()} {platform.machine()} {platform.processor()}".strip(),
        "questions": WORDINGS[wording],
        "prompts": prompts.hexdigest(),
        "model file": s.sheet.sha256,
        "sheet": {
            "name": s.sheet.name,
            "kind": s.sheet.kind,
            "server": asdict(s.sheet.server),
        },
        "server program": identity.get("build_fingerprint"),
        "pinned build": s.runtime.tag,
        "threads": s.threads,
        "gpu layers": s.gpu_layers,
        "pack": pack.sha256,
        "order of the options": ORDER_SCHEME,
        **{k.replace("_", " "): v for k, v in run.items()},
    }


def prompt_hash(request: DecisionRequest) -> str:
    """A hash of all a request says: the table as shown and the questions with their options."""
    said = [request.state, [asdict(q) for q in request.questions]]
    return hashlib.sha256(json.dumps(said, sort_keys=True).encode("utf-8")).hexdigest()


def _check_resume(resume: Mapping[str, Any], ours: Mapping[str, Any]) -> None:
    if resume.get("kind") != PARTIAL_KIND:
        raise ResumeError("not a partial file of a benchmark run")
    theirs = resume.get("facts", {}).get("fingerprint", {})
    for part, value in ours.items():
        if json.loads(json.dumps(theirs.get(part))) != json.loads(json.dumps(value)):
            raise ResumeError(f"the partial file was made with another {part}")


def _retry(ask_slot: Mapping[str, Any] | None) -> bool:
    """Whether a slot is asked (again) on going on: empty, or failed because of the server."""
    return ask_slot is None or (not ask_slot["ok"] and ask_slot.get("error_kind") == "server")


def _finish(raw: Mapping[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Copies of the records as they are scored: an instance whose first ask was made (or
    failed) is `asked`; an instance not reached because the run stopped stays `not_asked`
    and counts nowhere (the report says the run stopped early)."""
    out = []
    for record in raw.values():
        r = dict(record)
        if r["status"] != "too_long":
            r["status"] = "asked" if r["asks"] and r["asks"][0] is not None else "not_asked"
        out.append(r)
    return out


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
    resume: Mapping[str, Any] | None = None,
    checkpoint: Checkpoint | None = None,
    selection: Mapping[str, Any] | None = None,
    allow_unverified: bool = False,
    wording: str = KIT_WORDING,
) -> dict[str, Any]:
    say = progress or (lambda _text: None)
    identity = executable_identity(s)
    verification = result_verification(s, identity, allow_unverified)
    started = dt.datetime.now(dt.UTC)
    sent_requests = requests_of(wording)
    mixed = len(sent_requests) > 1
    questions = {
        (sent.name, reverse): question_set(pack.mask_below, reverse, sent.wording, pack.units)
        for sent in sent_requests
        for reverse in (False, True)
    }
    ordinary = s.sheet.kind == "ordinary"
    run = {"repeats": repeats, "order_seed": order_seed, "look_at": look_at, "hold_at": hold_at}
    states = {
        sent.name: {i.id: pack.state(i.table, facts=sent.facts) for i in items}
        for sent in sent_requests
    }
    shown = states[sent_requests[0].name]  # what a record's surface and hash describe
    prints = fingerprint(s, pack, items, states, identity, run, wording)
    plan = order_plan(items, repeats)
    # Not in the fingerprint: a longer limit cannot change an answer, only whether one arrives.
    timeouts = {s.request_timeout}
    records: dict[str, dict[str, Any]]
    if resume is not None:
        _check_resume(resume, prints)
        verification = _weaker(verification, resume["facts"].get("sheet_verification") or {})
        records = {r["id"]: json.loads(json.dumps(r)) for r in resume["records_raw"]}
        timeouts |= set(resume["facts"].get("request_timeouts", [REQUEST_TIMEOUT]))
        done = sum(1 for r in records.values() for a in r["asks"] if not _retry(a))
        say(f"Going on from a partial file: {done} asks already made.")
    else:
        records = {
            i.id: _new_record(i, pack.mask_below, pack.min_units, plan[i.id], shown[i.id])
            for i in items
        }
    limit = fit_limit(s, wording)
    server_info: dict[str, Any] = {}
    placements: list[dict[str, Any]] = []  # filled in by the server when it stops
    failure = ""
    asked_now = 0

    def result(partial: bool) -> dict[str, Any]:
        finished = _finish(records)
        chosen = [t for t in TYPES if any(i.type == t for i in items)]
        facts = _facts(
            s, pack, chosen, started, identity, server_info, limit, failure, run, wording
        )
        facts["backend"] = backend_facts(s, identity, placements)
        facts["fingerprint"] = prints
        facts["sheet_verification"] = verification
        facts["selection"] = dict(selection or {})
        facts["order_of_options"] = ORDER_SCHEME
        facts["request_timeouts"] = sorted(timeouts)  # of this run and those it went on from
        out: dict[str, Any] = {
            "kind": PARTIAL_KIND if partial else "decision-bench benchmark",
            "facts": facts,
            "records": finished,
            "scores": score(finished, chosen),
        }
        if partial:
            out["records_raw"] = list(records.values())
        return out

    try:
        with running_server(
            s.command,
            server_settings(s, cache_prompt=ordinary),
            s.out_dir / "logs" / s.run_name / "server.log",
            start_timeout=s.start_timeout,
            use_socket=s.use_socket,
        ) as server:
            placements.append(server.placement)
            server.client.timeout = s.request_timeout
            server_info = {
                "build_reported": server.build_info,
                "endpoint": server.endpoint.describe(),
                "argv": list(server.argv[len(s.command) :]),
            }
            adapter = make_adapter(
                s,
                server,
                Scoring(cache_prompt=True) if ordinary else None,
                min_validity=MIN_VALIDITY,
            )
            fitting = []
            for item in items:
                counted = {
                    name: token_count(server.client, per_item[item.id])
                    for name, per_item in states.items()
                }
                n = max(counted.values())  # every request's prompt must fit
                records[item.id]["tokens"] = n
                if mixed:
                    records[item.id]["request_tokens"] = counted
                if n > limit:
                    records[item.id]["status"] = "too_long"
                else:
                    records[item.id]["status"] = "not_asked"
                    fitting.append(item)
            say(
                f"{len(fitting)} of {len(items)} tables fit (at most {limit} tokens of table); "
                f"asking each {repeats} times"
                + (f", with {len(sent_requests)} requests each time." if mixed else ".")
            )
            rng = random.Random(order_seed)

            def ask_slot(item: Item, rep: int) -> bool:
                """Ask one table once; False when the server has died (nothing recorded)."""
                nonlocal failure, asked_now
                record = records[item.id]
                reverse = bool(record["reversed"][rep])
                t0 = time.monotonic()
                got: dict[str, dict[str, Answer]] = {}
                said: list[dict[str, Any]] = []  # recorded for a wording of several requests
                error: Exception | None = None
                for sent in sent_requests:
                    state = states[sent.name][item.id]
                    request = DecisionRequest(state, questions[sent.name, reverse])
                    t1 = time.monotonic()
                    try:
                        got[sent.name] = ask(adapter, request)
                    except (ProtocolError, ServerError) as err:
                        error = err
                    said.append(
                        {
                            "name": sent.name,
                            "shown": shown_hash(state),
                            "prompt": prompt_hash(request),
                            "seconds": time.monotonic() - t1,
                            "ok": error is None,
                        }
                    )
                    if error is not None:
                        break  # one failed request fails the ask
                slot: dict[str, Any]
                if error is not None:
                    if not server.alive():
                        failure = (
                            f"the server stopped while table {item.id} was asked "
                            f"({type(error).__name__}: {error})"
                        )
                        return False
                    which = f"request {said[-1]['name']}: " if mixed else ""
                    slot = {
                        "reversed": reverse,
                        "ok": False,
                        "error_kind": "server" if isinstance(error, ServerError) else "answer",
                        "error": f"{which}{type(error).__name__}: {error}",
                        "seconds": time.monotonic() - t0,
                    }
                else:
                    answers, source = take_answers(wording, got)
                    probs = fold_parts({q: dict(a.probabilities) for q, a in answers.items()})
                    slot = {
                        "reversed": reverse,
                        "ok": True,
                        "seconds": time.monotonic() - t0,
                        "answers": probs,
                        "grade": kit_grade(probs, look_at, hold_at),
                        "grade_only": grade_only(probs),
                        # of every answer received, also one not taken
                        "validity": min(
                            (
                                a.validity
                                for one in got.values()
                                for a in one.values()
                                if a.validity is not None
                            ),
                            default=None,
                        ),
                    }
                    if mixed:
                        slot["from"] = source
                if mixed:
                    slot["requests"] = said
                record["asks"][rep] = slot
                asked_now += 1
                if checkpoint and asked_now % CHECKPOINT_EVERY == 0:
                    checkpoint(result(partial=True))
                return True

            stopped = False
            for rep in range(repeats):
                order = list(fitting)
                rng.shuffle(order)
                for n, item in enumerate(order, start=1):
                    if not _retry(records[item.id]["asks"][rep]):
                        continue
                    if not ask_slot(item, rep):
                        stopped = True
                        break
                    if n % 10 == 0 or n == len(order):
                        say(f"ask {rep + 1} of {repeats}: {n} of {len(order)} tables")
                if stopped:
                    break
            # A request that failed because of the server (a timeout, an error reply) while the
            # server still runs is asked once more at the end, after a pause: a laptop that
            # slept, a busy machine. What still fails stays in the partial file for --resume.
            again = [
                (item, rep)
                for rep in range(repeats)
                for item in fitting
                if (slot := records[item.id]["asks"][rep]) is not None
                and not slot["ok"]
                and slot.get("error_kind") == "server"
            ]
            if again and not stopped:
                say(f"Asking {len(again)} tables again whose request failed on the server side.")
                time.sleep(RETRY_PAUSE)
                for item, rep in again:
                    if not ask_slot(item, rep):
                        break
    except (ServerError, ProtocolError) as err:
        # also an answer of /tokenize that is no token list, before any table was asked
        failure = f"{type(err).__name__}: {err}"
    except KeyboardInterrupt:
        if checkpoint:
            checkpoint(result(partial=True))
        raise
    if checkpoint and (failure or _server_failed(records)):
        checkpoint(result(partial=True))
    return result(partial=False)


def _server_failed(records: Mapping[str, Mapping[str, Any]]) -> int:
    """Asks whose request failed on the server side: --resume asks them again."""
    return sum(
        1
        for r in records.values()
        for a in r["asks"]
        if a is not None and not a["ok"] and a.get("error_kind") == "server"
    )


def result_verification(
    s: Settings, identity: dict[str, Any], allow_unverified: bool
) -> dict[str, Any]:
    """Whether the result counts as verified, or a refusal.

    The owner's rule for the benchmark (decision 20 of the PR): a sheet must record a pass of
    every check on the pinned build (design 6.10). That record says nothing about another
    program, so the program must also come from a pinned archive, as for the checks. Each is
    refused unless asked for (`allow_unverified`, `Settings.allow_unpinned`); the result is
    then marked unverified."""
    why = []
    refusal = unpinned_refusal(identity, s.allow_unpinned)
    if refusal:
        raise VerifyError("not_pinned", refusal)
    if not identity["pinned_archive"]:
        why.append("the server program matches none of the pinned archives")
    try:
        require_verified(s.sheet, s.runtime)
    except VerifyError:
        if not allow_unverified:
            raise
        why.append("the sheet records no pass of the checks on the pinned build")
    return {
        "verified": not why,
        "build": s.sheet.verified_build or None,
        "why": "; ".join(why) or None,
    }


def _weaker(now: dict[str, Any], before: Mapping[str, Any]) -> dict[str, Any]:
    """A run that goes on from an unverified partial file keeps that mark: some of its answers
    were given before."""
    if before.get("verified") is True or not now["verified"]:
        return now
    reason = before.get("why") or "it records no verification"
    return {**now, "verified": False, "why": f"it goes on from an unverified file: {reason}"}


def _facts(
    s: Settings,
    pack: Pack,
    chosen_types: Sequence[str],
    started: dt.datetime,
    identity: dict[str, Any],
    server_info: Mapping[str, Any],
    limit: int,
    failure: str,
    run: Mapping[str, Any],
    wording: str,
) -> dict[str, Any]:
    finished = dt.datetime.now(dt.UTC)
    sheet = s.sheet
    return {
        "tool_version": __version__,
        "label": s.label,
        "run_name": s.run_name,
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
        "threads": "build default" if s.threads is None else s.threads,
        "pack": {
            "name": pack.name,
            "sha256": pack.sha256,
            "seed": pack.seed,
            "made_by": pack.made_by,
            "mask_below": pack.mask_below,
            "min_units": pack.min_units,
            "units": pack.units,
        },
        "questions": WORDINGS[wording],
        "wording": wording,
        "look_at": run["look_at"],
        "hold_at": run["hold_at"],
        "repeats": run["repeats"],
        "order_seed": run["order_seed"],
        "fit_limit_tokens": limit,
        "types": list(chosen_types),
        "failure": failure,
    }
