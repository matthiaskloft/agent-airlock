"""The search for agent programs (docs/formats.md, section 13.8), with invented processes; and,
on a disposable Windows machine, the real list of processes."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent_airlock import agent_programs as ap
from agent_airlock.agent_programs import Finding, Process

ME, OTHER = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"


def proc(name: str, *command: str, pid: int = 10, owner: str | None = ME) -> Process:
    return Process(pid, name, owner, (name, *command) if command else None)


def judged(*found: Process, extra: tuple[str, ...] = (), skip: tuple[int, ...] = ()):
    return ap.judge(found, ME, extra, frozenset(skip))


@pytest.mark.parametrize("name", ap.LISTED)
def test_every_listed_name_is_found_without_case(name: str) -> None:
    assert judged(proc(name.upper())) == Finding("agent_running", (name,))


def test_a_name_that_only_contains_a_listed_one_is_passed_over() -> None:
    assert judged(proc("claude-helper.exe"), proc("notcodex.exe"), proc("explorer.exe")) is None


def test_the_owners_names_are_added_and_take_none_away() -> None:
    found = judged(proc("MyAgent.exe"), proc("codex.exe"), extra=("myagent.exe",))
    assert found == Finding("agent_running", ("codex.exe", "myagent.exe"))


def test_the_launcher_and_the_helper_are_left_out_by_their_numbers() -> None:
    helper = proc("powershell.exe", pid=7, owner=None)
    assert judged(helper, proc("python.exe", pid=8), skip=(7, 8)) is None
    assert judged(helper, skip=(8,)) == Finding("command_unreadable", ("powershell.exe",), 7)


def test_a_process_of_another_account_is_passed_over() -> None:
    assert judged(proc("claude.exe", owner=OTHER), proc("node.exe", owner=OTHER)) is None


def test_an_owner_that_cannot_be_read_counts_as_the_owner() -> None:
    assert judged(proc("claude.exe", owner=None)) == Finding("agent_running", ("claude.exe",))
    assert judged(proc("node.exe", owner=None)) == Finding("command_unreadable", ("node.exe",), 10)
    assert judged(proc("svchost.exe", owner=None)) is None


def test_a_found_program_is_said_before_an_unreadable_command_line() -> None:
    found = judged(proc("node.exe", pid=3), proc("cursor.exe", pid=4))
    assert found == Finding("agent_running", ("cursor.exe",))


NPM = r"C:\tools\npm\node_modules"


@pytest.mark.parametrize(
    ("host", "command", "program"),
    [
        ("node.exe", (NPM + r"\@anthropic-ai\claude-code\cli.js",), "claude.exe"),
        (
            "node.exe",
            ("--max-old-space-size=99", NPM + r"\@openai\codex\bin\codex.js"),
            "codex.exe",
        ),
        ("node.exe", ("-r", "x.js", NPM + r"\@github\copilot\index.js"), "copilot.exe"),
        ("node.exe", ("--", NPM + r"\@google\gemini-cli\dist\index.js"), "gemini.exe"),
        ("bun.exe", ("x", "@openai/codex"), "codex.exe"),
        ("deno.exe", ("run", "-A", "npm:@anthropic-ai/claude-code"), "claude.exe"),
        ("python.exe", ("-m", "aider"), "aider.exe"),
        ("python.exe", ("-maider.main",), "aider.exe"),
        ("py.exe", ("-3.12", r"C:\tools\Scripts\aider-script.py"), "aider.exe"),
        ("pythonw.exe", ("-X", "utf8", r"C:\x\site-packages\aider\main.py"), "aider.exe"),
        ("powershell.exe", ("-NoProfile", "-File", r"C:\x\npm\codex.ps1"), "codex.exe"),
        ("powershell.exe", ("-ExecutionPolicy", "Bypass", "-f", r"C:\x\claude.ps1"), "claude.exe"),
        ("pwsh.exe", (r"C:\x\npm\gemini.ps1",), "gemini.exe"),
        # A value of an option that is not known to take one, and packages with a version.
        ("node.exe", ("--max-old-space-size", "8192", NPM + r"\@openai\codex\x.js"), "codex.exe"),
        ("bun.exe", ("--cwd", "work", "run", "claude"), "claude.exe"),
        ("bun.exe", ("x", "@openai/codex@1.2.3"), "codex.exe"),
        ("deno.exe", ("run", "npm:/@anthropic-ai/claude-code@latest/cli"), "claude.exe"),
        ("bun.exe", ("x", "@openai/codex-sdk"), None),
        ("node.exe", ("--title=x", "server.js", "claude.js"), None),
        # Not the script that runs, or not a script of the list.
        ("node.exe", ("server.js", NPM + r"\@openai\codex\bin\codex.js"), None),
        ("node.exe", ("-e", "claude.js"), None),
        ("node.exe", ("claude-notes.js",), None),
        ("python.exe", ("-c", "aider"), None),
        ("python.exe", ("train.py", "-m", "aider"), None),
        ("python.exe", ("-m", "aiderx"), None),
        ("powershell.exe", ("-Command", r"C:\x\codex.ps1"), None),
        ("powershell.exe", (), None),
    ],
)
def test_the_script_that_a_script_host_runs_decides(
    host: str, command: tuple[str, ...], program: str | None
) -> None:
    assert ap.script_program(host, (host, *command)) == program


def test_a_list_that_cannot_be_read_refuses() -> None:
    def broken() -> None:
        raise OSError

    unreadable = Finding("processes_unreadable")
    assert ap.look((), frozenset(), listing=lambda: None) == unreadable
    assert ap.look((), frozenset(), listing=broken) == unreadable
    assert ap.look((), frozenset(), listing=lambda: (ME, (proc("explorer.exe"),))) is None


# The real list is read on GitHub's machines alone: on a person's computer it would read the
# command lines of their own programs.
@pytest.mark.skipif(
    sys.platform != "win32" or not os.environ.get("CI"), reason="a disposable Windows machine"
)
def test_the_real_list_finds_a_harmless_script_under_a_listed_name(tmp_path: Path) -> None:
    script = tmp_path / "codex.py"
    script.write_text("import sys\nprint('ready', flush=True)\nsys.stdin.read()\n")
    with subprocess.Popen(
        [sys.executable, str(script)], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as held:
        assert held.stdout is not None and held.stdout.readline().strip() == b"ready"
        read = ap.processes()
        held.communicate(timeout=30)
    assert read is not None
    me, found = read
    ours = [p for p in found if p.command is not None and str(script) in p.command]
    assert ours and all(p.owner == me for p in ours)
    assert ap.judge(ours, me, (), frozenset()) == Finding("agent_running", ("codex.exe",))
    (own,) = [p for p in found if p.pid == os.getpid()]
    assert own.owner == me and own.command is not None
