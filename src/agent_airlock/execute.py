"""The part a preview shares with the planned run (docs/formats.md, section 12.1): the code
folder, the container, the gate and the clean-up.

A caller gives the data folder. `airlock preview` writes one of stand-in data; `airlock run` will
give another one and write the ledger's start entry in `before_start`.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from agent_airlock import code, export, runner
from agent_airlock.config import Config
from agent_airlock.export import Cell, Finding
from agent_airlock.runner import RunnerError, RunPaths, RunResult

EXPORT_NAME = "export.tsv"
# Where the code of a run may name the step it is in (section 12.4).
STEP_NAME = "step.txt"
MAX_STEP_BYTES = 100


@dataclass(frozen=True)
class Executed:
    outcome: str  # finished (the gate passed the export), or why there is none: OUTCOMES below
    result: RunResult
    cells: tuple[Cell, ...] = ()  # only with outcome `finished`
    findings: tuple[Finding, ...] = ()  # only with `export_refused`
    export: bytes = b""  # only with outcome `finished`
    step: str | None = None  # the step the code named, if it is one of `[run] steps`


# The outcomes: those of the runner, and those of the gate. All but `finished` are failures.
OUTCOMES = (*runner.OUTCOMES, "export_missing", "export_refused")


def _clear(config: Config, out: Path, podman: Sequence[str]) -> None:
    """Remove what runs left: their containers, then what is in the output folder. Call with the
    run lock held: no kit is then supervising any of them."""
    if out.is_dir():  # a missing output folder is reported by the run itself
        runner.clear_leftovers(out, config.run.output_entries, podman=podman)


def _step(config: Config, out: Path) -> str | None:
    try:
        data = runner.read_output(out, STEP_NAME, config, MAX_STEP_BYTES)
    except RunnerError:
        return None
    name = data.decode("ascii", errors="replace").removesuffix("\n")
    return name if name in config.run.steps else None


def _judge(config: Config, out: Path, result: RunResult) -> Executed:
    if result.outcome != "finished":
        # After a failed run the output passed the folder checks; after the others it is empty.
        step = _step(config, out) if result.outcome == "failed" else None
        return Executed(result.outcome, result, step=step)
    try:
        data = runner.read_output(
            out, EXPORT_NAME, config, export.max_bytes(config.export.max_lines)
        )
    except RunnerError as err:
        if str(err) == "output_absent":
            return Executed("export_missing", result, step=_step(config, out))
        if str(err) == "output_too_large":
            return Executed(
                "export_refused", result, findings=(Finding(0, "too_large", ""),),
                step=_step(config, out),
            )  # fmt: skip
        raise
    cells, findings = export.parse_export(data, config.export)
    if findings:
        return Executed("export_refused", result, findings=findings, step=_step(config, out))
    return Executed("finished", result, cells=cells, export=data)


def execute(
    config: Config,
    stream: bytes,
    commit: str,
    data: Path,
    image_digest: str,
    *,
    code_dir: Path,
    out: Path,
    podman: Sequence[str] = ("podman",),
    before_start: Callable[[], None] | None = None,
) -> Executed:
    """Run the commit packed in `stream` on the data in `data` and pass its export through the
    gate. Code folders are made under `code_dir`; `out` is the output area.

    Holds the run lock throughout. What an interrupted run left is removed first, and the output
    area is emptied again at the end, also after an error or Ctrl-C. `before_start` is called
    after every check, right before the container starts; if it raises, none starts.

    Raises CodeError, RunnerError and what `before_start` raises.

    Written for invented data. Before `run` uses it for real data, see docs/formats.md, section
    12.6: the code chooses the outcome, the step and the messages, and the clearing at the start
    would delete the output of a crashed run that has no end entry yet.
    """
    with runner.run_lock():
        _clear(config, out, podman)
        with code.code_folder(stream, commit, config.run.code, code_dir) as folder:
            paths = RunPaths(str(folder), str(data), str(out))
            try:
                result = runner.locked_run(
                    config, paths, image_digest, podman=podman, before_start=before_start
                )
                done = _judge(config, out, result)
            except BaseException as error:
                try:
                    _clear(config, out, podman)
                except RunnerError as also:
                    error.add_note(f"the output area was not emptied: {also}; run `airlock clear`")
                raise
            _clear(config, out, podman)
    return done


__all__ = ["EXPORT_NAME", "OUTCOMES", "STEP_NAME", "Executed", "execute"]
