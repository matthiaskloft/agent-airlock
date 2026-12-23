"""Steps of an install: what both halves (Windows and Linux) print in a dry run and run in apply.

A plan is built from read-only commands only. Its steps are the changes, in order; each is an
argument list, optionally with standard input (the bytes of a file it writes). A step may carry
a condition (run only if a read command exits 1) and a requirement on its own output.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from agent_airlock.hosts.command import Host, display

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2


class InstallRefusedError(Exception):
    """Install cannot go on. The message is a fixed text, never host output.

    `remove` names instances the owner has to remove by hand before install can go on.
    """

    def __init__(self, message: str, remove: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.remove = remove


@dataclass(frozen=True)
class Step:
    """One change to the host: a command, optionally with standard input (a file it writes)."""

    title: str
    argv: tuple[str, ...]
    instance: str = ""  # the WSL instance the step changes, if any
    stdin: bytes | None = None
    writes: str | None = None  # the file the command writes, for the person reading the plan
    timeout: int = 60
    # Run only if this read command exits with 1; 0 skips the step, anything else stops.
    unless: tuple[str, ...] | None = None
    # With `unless`: exit 0 skips the step only if this accepts the command's output.
    unless_output: Callable[[bytes], bool] | None = None
    unless_text: str = ""  # what `unless_output` demands, for the person reading the plan
    # Before running: the file at this path of the host must still have this SHA-256.
    image_check: tuple[str, str] | None = None
    # After running: the step counts as done only if this accepts its standard output.
    require: Callable[[bytes], bool] | None = None
    require_text: str = ""  # what `require` demands, for the person reading the plan
    # With `require`: what to say instead, from the output it did not accept.
    refusal: Callable[[bytes], str] | None = None
    shown_stdin: bool = True  # False for binary input (a wheel): only its size is printed
    # A folder of the machine running install to create instead of a command (argv is empty).
    make_folder: str | None = None
    # Instead of a command (argv is empty): a probe that prints what it found and never fails
    # the install; `shown` describes it in the plan.
    action: Callable[[Host, Callable[[str], None]], None] | None = None
    shown: tuple[str, ...] = ()


@dataclass
class Plan:
    notes: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    manual: list[str] = field(default_factory=list)


# The umasks root's writing commands run under, whatever the host's own is: a file or folder of
# the kit is never writable by another account, not even before its mode is set.
CLOSED = "077"  # one file: root's alone until its owner and mode are set
SHARED = "022"  # many files that others must read


# Sets the umask given first, then becomes the command that follows. No shell is involved.
UMASK_SCRIPT = "import os,sys;os.umask(int(sys.argv[1],8));os.execvp(sys.argv[2],sys.argv[2:])"


def under_umask(prefix: Sequence[str], umask: str, *command: str) -> tuple[str, ...]:
    """`command` run under `umask`."""
    return (*prefix, "python3", "-I", "-c", UMASK_SCRIPT, umask, *command)


def write_new(prefix: Sequence[str], path: str) -> tuple[str, ...]:
    """A command that writes its standard input to a file that must not exist yet.

    `dd conv=excl` opens the file with O_EXCL: if anything appeared at the path since the plan
    was made, the step fails and nothing is overwritten. The file is made root's alone
    (under_umask); the caller sets its owner and mode.
    """
    return under_umask(prefix, CLOSED, "dd", f"of={path}", "conv=excl", "status=none")


def print_steps(steps: Sequence[Step], out: Callable[[str], None], first: int = 1) -> None:
    for number, step in enumerate(steps, start=first):
        out(f"step {number}: {step.title}")
        if step.make_folder is not None:
            out(f"  makes the folder {step.make_folder} (and any missing parent)")
            continue
        if step.action is not None:
            for line in step.shown:
                out(f"  {line}")
            continue
        if step.unless is not None and step.unless_output is not None:
            out(f"  only if this does not show {step.unless_text}: {display(list(step.unless))}")
        elif step.unless is not None:
            out(f"  only if this exits with 1: {display(list(step.unless))}")
        out(f"  run: {display(list(step.argv))}")
        if step.require is not None:
            out(f"  then its output must show {step.require_text}")
        if step.stdin is not None:
            what = f"writes {step.writes}" if step.writes else "reads from its standard input"
            if not step.shown_stdin:
                out(f"  {what}: {len(step.stdin)} bytes")
                continue
            out(f"  {what}:")
            for line in step.stdin.decode("utf-8", "replace").splitlines():
                out(f"    | {line}")


def print_plan(plan: Plan, out: Callable[[str], None]) -> None:
    for note in plan.notes:
        out(f"checked: {note}")
    for line in plan.manual:
        out(f"manual: {line}")
    print_steps(plan.steps, out)


@dataclass
class Outcome:
    code: int
    touched: list[str]  # instances changed so far
    message: str = ""  # the last line to print when code is not 0


# useradd and usermod write the user databases and lastlog; on GitHub's Ubuntu machine one
# useradd waited on the disk for 35 seconds, and some ran into a 60 second limit.
USER_TIMEOUT = 300
ERROR_LINES = 10
ERROR_WIDTH = 200


def error_tail(stderr: bytes) -> list[str]:
    """The last lines of a failed command's error output, for the owner to read. Printable
    ASCII only (anything else becomes ?), each line cut to ERROR_WIDTH."""
    text = stderr.replace(b"\x00", b"").decode("ascii", "replace")
    lines = [
        "".join(c if " " <= c <= "~" else "?" for c in line)[:ERROR_WIDTH]
        for line in text.splitlines()
        if line.strip()
    ]
    return lines[-ERROR_LINES:]


def run_steps(
    steps: Sequence[Step], host: Host, out: Callable[[str], None], first: int = 1
) -> Outcome:
    """Run the steps in order; stop at the first that fails. Removes nothing by itself: only
    what a step's command removes."""
    touched: list[str] = []
    for number, step in enumerate(steps, start=first):
        if step.image_check is not None:
            path, expected = step.image_check
            if host.sha256(path) != expected:
                return Outcome(
                    EXIT_REFUSED, touched, f"refused: step {number}: the image file changed"
                )
        if step.unless is not None:
            asked = host.run(list(step.unless))
            probe = asked.returncode
            if probe == 0 and step.unless_output is not None:
                probe = 0 if step.unless_output(asked.stdout) else 1
            if probe == 0:
                out(f"skipped: step {number}: {step.title}")
                continue
            if probe != 1:  # 1: the condition is false; anything else: no answer
                return Outcome(
                    EXIT_USAGE,
                    touched,
                    f"failed: step {number}: its condition could not be checked"
                    f" (exit code {probe})",
                )
        if step.make_folder is not None:
            if not host.make_folder(step.make_folder):
                return Outcome(
                    EXIT_USAGE, touched, f"failed: step {number}: {step.title}: not made"
                )
            out(f"done: step {number}: {step.title}")
            continue
        if step.action is not None:
            step.action(host, out)
            _touch(touched, step)
            out(f"done: step {number}: {step.title}")
            continue
        done = host.run(list(step.argv), stdin=step.stdin, timeout=step.timeout)
        if done.returncode != 0:
            for line in error_tail(done.stderr):
                out(f"  stderr | {line}")
            return Outcome(
                EXIT_USAGE,
                touched,
                f"failed: step {number}: {step.title}: exit code {done.returncode}",
            )
        if step.require is not None and not step.require(done.stdout):
            _touch(touched, step)
            if step.refusal is not None:
                return Outcome(
                    EXIT_REFUSED,
                    touched,
                    f"refused: step {number}: {step.title}: {step.refusal(done.stdout)}",
                )
            return Outcome(
                EXIT_REFUSED,
                touched,
                f"refused: step {number}: {step.title}: its output does not show"
                f" {step.require_text}",
            )
        _touch(touched, step)
        out(f"done: step {number}: {step.title}")
    return Outcome(EXIT_OK, touched)


def _touch(touched: list[str], step: Step) -> None:
    """An instance counts as changed by this run only once a step on it has succeeded: a failed
    import made nothing (and the name may be someone else's)."""
    if step.instance and step.instance not in touched:
        touched.append(step.instance)
