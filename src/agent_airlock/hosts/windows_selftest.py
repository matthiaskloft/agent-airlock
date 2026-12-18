"""`selftest` for a Windows host: the agent instance's part. Run by the owner.

The agent instance checks run here, from Windows. Everything about the runner (doctor of the
runner host, the runner's limits, the container, gate and ledger checks) runs inside the runner
instance, where the kit is: the launcher forwards `selftest` there (`runner_selftest`). Every
command inside an instance is started with `--exec`: no shell of the instance reads it, and the
only shell scripts run are fixed texts of this module.

The checks attempt what they rule out: the agent user tries to read every drive folder and to
mount drive C:, and tries to start a Windows program (hosts/windows_probe.py). A check is ok only
on positive evidence that the attempt was refused; an attempt that could not be made is not_run.
The counter-test that install ran before the instance was locked down shows that the same launch
does start where interop is on, so a refusal here means something.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping, Sequence

from agent_airlock.config import Config
from agent_airlock.hosts import windows, windows_probe
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.windows import CommandResult, wsl_exec
from agent_airlock.selftest import Result, failed, not_run, ok

WSL = "wsl.exe"
BINFMT = "/proc/sys/fs/binfmt_misc"
AGENT_NAMES = (
    "agent_no_windows_drives",
    "agent_no_windows_programs",
    "agent_programs_counter_test",
    "agent_probe_cleanup",
)
# Run as the agent user. Every line it prints is one of: "visible", "missing <tool>",
# "no_folder", "mounted", "refused <exit code>". Drive folders are /mnt/<letter> (automount's
# root); with automount off none may hold anything the user can list.
DRIVES_SCRIPT = """\
for tool in mount mountpoint mktemp; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing $tool"; exit 0; }
done
for d in /mnt/[a-z]; do
  [ -d "$d" ] || continue
  if [ -n "$(ls -A "$d" 2>/dev/null)" ]; then echo visible; exit 0; fi
done
t=$(mktemp -d) || { echo no_folder; exit 0; }
mount -t drvfs 'C:' "$t" >/dev/null 2>&1; rc=$?
if mountpoint -q "$t"; then echo mounted; exit 0; fi
rmdir "$t"
echo "refused $rc"
"""
_REFUSED = re.compile(r"refused ([1-9][0-9]{0,2})\n", re.ASCII)
_ENTRY = re.compile(r"[A-Za-z0-9_.-]{1,64}", re.ASCII)
_INTEROP_ENTRY = re.compile(r"WSLInterop[A-Za-z0-9_-]{0,32}", re.ASCII)

Note = Callable[[str], None]


def _as(name: str, user: str, *command: str) -> list[str]:
    return [*wsl_exec(name, user), *command]


def _status(checks: Sequence[windows.Check], name: str) -> str:
    for check in checks:
        if check.name == name:
            return check.status
    return windows.MISSING


def _first_line(host: Host, argv: list[str]) -> str | None:
    """The first line a command printed, or None if it did not run or printed no text."""
    done = host.run(argv)
    if done.returncode != 0:
        return None
    try:
        lines = done.stdout.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return None
    return lines[0] if lines else None


def drives_check(
    host: Host,
    name: str,
    user: str,
    checks: Sequence[windows.Check],
    note: Note = lambda _line: None,
) -> Result:
    """doctor finds automount off and no drive mounted, and the agent user's own attempts to
    list a drive folder and to mount drive C: both come to nothing."""
    check = AGENT_NAMES[0]
    drives = _status(checks, "agent_drives_not_mounted")
    automount = _status(checks, "agent_automount_off")
    if windows.MISSING in (drives, automount):
        return not_run(check, "doctor could not look (missing)")
    if drives != windows.OK or automount != windows.OK:
        return failed(check, "doctor finds automount on or a drive mounted")
    done = host.run(_as(name, user, "sh", "-c", DRIVES_SCRIPT))
    out = done.stdout.decode("ascii", "replace") if done.returncode == 0 else ""
    shown = "".join(c if " " <= c <= "~" else "?" for c in out.strip())[:80]
    note(f"drive attempts: exit {done.returncode}, {shown or 'no output'}")
    if out == "visible\n":
        return failed(check, "the agent user can list a drive folder under /mnt")
    if out == "mounted\n":
        return failed(check, "the agent user could mount drive C:")
    if _REFUSED.fullmatch(out):
        return ok(
            check,
            "doctor finds no drive; the agent user lists no drive folder and its mount of"
            " drive C: is refused",
        )
    return not_run(check, "the attempts to reach a drive could not be made")


def binfmt_note(host: Host, name: str, user: str) -> str:
    """The kernel's WSLInterop binfmt_misc handler, for information only: it is kernel-wide
    and stays enabled with interop off (observed), so it decides nothing."""
    prefix = "binfmt_misc (information, not a check): "
    listing = host.run(_as(name, user, "ls", "-A", BINFMT))
    try:
        entries = listing.stdout.decode("utf-8").splitlines() if listing.returncode == 0 else []
    except UnicodeDecodeError:
        entries = []
    if "status" not in entries:
        return prefix + "not readable in the agent instance"
    found = [e for e in entries if _INTEROP_ENTRY.fullmatch(e) and _ENTRY.fullmatch(e)]
    if not found:
        return prefix + "no WSLInterop handler"
    states = {_first_line(host, _as(name, user, "cat", f"{BINFMT}/{e}")) for e in found}
    state = "enabled" if "enabled" in states else "disabled" if states == {"disabled"} else "?"
    return prefix + f"a WSLInterop handler is {state} (kernel-wide)"


def programs_checks(
    host: Host,
    name: str,
    user: str,
    interop_conf: str,
    environ: Mapping[str, str],
    note: Note,
) -> list[Result]:
    """The agent user's start of a Windows program is refused, the counter-test recorded at
    install showed that the same probe starts where interop is on, and the probe is gone."""
    check, counter, cleanup = AGENT_NAMES[1], AGENT_NAMES[2], AGENT_NAMES[3]
    note(binfmt_note(host, name, user))
    probe = windows_probe.load_probe(host, environ)
    if isinstance(probe, str):
        reason = "no verified probe: " + probe
        return [not_run(check, reason), not_run(counter, reason), ok(cleanup, "nothing placed")]
    results = [_counter_check(host, name, user, probe)]
    if interop_conf == windows.MISSING:
        results.insert(0, not_run(check, "doctor could not read wsl.conf"))
        return [*results, ok(cleanup, "nothing placed")]
    if interop_conf != windows.OK:
        results.insert(0, failed(check, "wsl.conf does not switch interop off"))
        return [*results, ok(cleanup, "nothing placed")]
    found, removed = windows_probe.launch(host, name, user, probe)
    note(windows_probe.describe(found))
    for line in found.stderr_tail:
        note(f"launch probe stderr | {line}")
    if found.verdict == windows_probe.STARTED:
        main = failed(check, "the agent user started a Windows program: " + found.reason)
    elif found.verdict in windows_probe.REFUSED:
        main = ok(check, "the agent user's start of whoami.exe is refused: " + found.reason)
    else:
        main = not_run(check, found.reason)
    done = (
        ok(cleanup, "the probe's folder was removed")
        if removed
        else failed(cleanup, "the probe's folder could not be removed")
    )
    return [main, *results, done]


def _counter_check(host: Host, name: str, user: str, probe: windows_probe.Probe) -> Result:
    check = AGENT_NAMES[2]
    done = host.run(_as(name, user, "cat", windows_probe.RECORD_PATH))
    if done.returncode != 0:
        return not_run(check, "install recorded no counter-test in this instance")
    found = windows_probe.read_record(done.stdout)
    if found is None:
        return not_run(check, "the counter-test record cannot be read")
    verdict, digest = found
    if verdict != windows_probe.STARTED:
        return failed(
            check,
            "at install the probe did not start even with interop on: a refusal proves nothing",
        )
    if digest != probe.sha256:
        return not_run(check, "the counter-test used another whoami.exe (Windows was updated?)")
    return ok(
        check,
        "at install, before lockdown, the same whoami.exe started as the agent user here",
    )


def agent_checks(
    config: Config,
    host: Host,
    checks: Sequence[windows.Check],
    environ: Mapping[str, str] | None = None,
    note: Note = lambda _line: None,
) -> list[Result]:
    """The agent instance sees no Windows drive and cannot start Windows programs."""
    win = config.windows
    name, user = win.agent_distribution, win.agent_user
    env = os.environ if environ is None else environ
    interop = _status(checks, "agent_interop_off")
    return [
        drives_check(host, name, user, checks, note),
        *programs_checks(host, name, user, interop, env, note),
    ]


def agent_selftest(
    config: Config,
    host: Host,
    environ: Mapping[str, str] | None = None,
    note: Note = lambda _line: None,
) -> list[Result]:
    """The checks of the agent instance, made from Windows. The runner's self-test runs inside
    the runner instance (`runner_selftest`, forwarded by the launcher)."""

    def run(argv: Sequence[str]) -> CommandResult:
        return host.run(list(argv))

    return agent_checks(config, host, windows.doctor(config.windows, run), environ, note)
