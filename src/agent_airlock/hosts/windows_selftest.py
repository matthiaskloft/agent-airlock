"""`selftest` for a Windows host: the agent instance's part. Run by the owner.

The agent instance checks run here, from Windows. Everything about the runner (doctor of the
runner host, the runner's limits, the container, gate and ledger checks) runs inside the runner
instance, where the kit is: the launcher forwards `selftest` there (`runner_selftest`). Every
command inside an instance is started with `--exec`: no shell of the instance reads it, and the
only shell scripts run are fixed texts of this module.

The checks attempt what they rule out: the agent user tries to list every drive folder and to
write into /mnt/wsl (the folder all instances share), and the agent user and the runner user
each try to start a Windows program (hosts/windows_probe.py). A check is ok only on positive
evidence that the attempt was refused; an attempt that could not be made is not_run. The
counter-test that install ran before the agent instance was locked down shows that the same
launch does start where interop is on, so a refusal here means something.

Not attempted: a mount as root (a user with root could mount a drive; agent_user_no_sudo is what
rules root out), and any channel over the network WSL shares with Windows.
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
    "agent_cannot_write_mnt_wsl",
    "agent_no_windows_programs",
    "agent_programs_counter_test",
    "agent_probe_cleanup",
    "runner_no_windows_programs",
    "runner_probe_cleanup",
)
# Run as the agent user; prints "visible" or "none". Drive folders are /mnt/<letter>
# (automount's root); with automount off none may hold anything the user can list. A mount
# attempt is not made: a user without root is refused whether or not drives could be mounted.
DRIVES_SCRIPT = """\
for d in /mnt/[a-z]; do
  [ -d "$d" ] || continue
  if [ -n "$(ls -A "$d" 2>/dev/null)" ]; then echo visible; exit 0; fi
done
echo none
"""
# Run as the agent user; prints "absent", "wrote" (and removes the file again) or "refused".
SHARED_SCRIPT = """\
[ -d /mnt/wsl ] || { echo absent; exit 0; }
f=$(mktemp /mnt/wsl/airlock-probe.XXXXXXXXXX 2>/dev/null) || { echo refused; exit 0; }
rm -f -- "$f"
echo wrote
"""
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
    """doctor finds automount off and no drive mounted, and the agent user's own attempt to
    list a drive folder comes to nothing."""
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
    note(f"drive attempt: exit {done.returncode}, {shown or 'no output'}")
    if out == "visible\n":
        return failed(check, "the agent user can list a drive folder under /mnt")
    if out == "none\n":
        return ok(
            check,
            "doctor finds no drive; the agent user lists no drive folder under /mnt (a mount"
            " as root is not attempted)",
        )
    return not_run(check, "the attempt to list a drive folder could not be made")


def shared_check(host: Host, name: str, user: str, note: Note) -> Result:
    """The agent user cannot write into /mnt/wsl, the tmpfs WSL shares between all instances
    (the runner's included)."""
    check = AGENT_NAMES[1]
    done = host.run(_as(name, user, "sh", "-c", SHARED_SCRIPT))
    out = done.stdout.decode("ascii", "replace") if done.returncode == 0 else ""
    note(f"write attempt in /mnt/wsl: exit {done.returncode}, {out.strip()[:20] or 'no output'}")
    if out == "wrote\n":
        return failed(check, "the agent user wrote into /mnt/wsl, which every WSL instance shares")
    if out in ("absent\n", "refused\n"):
        return ok(check, "the agent user cannot write into /mnt/wsl (absent or refused)")
    return not_run(check, "the write attempt in /mnt/wsl could not be made")


def mounts_note(host: Host, name: str, user: str) -> str:
    """The mounts of the agent instance that are not on the allow-list, for the owner."""
    result = host.run(_as(name, "root", "cat", "/proc/mounts"))
    text = result.stdout.decode("utf-8", "replace") if result.returncode == 0 else ""
    found = windows.unexpected_mounts(text)
    if found is None:
        return "mounts: /proc/mounts cannot be read"
    return "mounts not on the list: " + ("; ".join(found) if found else "none")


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
    check, counter, cleanup = AGENT_NAMES[2], AGENT_NAMES[3], AGENT_NAMES[4]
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
    main, done = launch_check(host, name, user, probe, check, cleanup, note)
    return [main, *results, done]


def launch_check(
    host: Host,
    name: str,
    user: str,
    probe: windows_probe.Probe,
    check: str,
    cleanup: str,
    note: Note,
) -> tuple[Result, Result]:
    """`user` in instance `name` tries to start the probe: ok only on the observed refusal."""
    who = "the agent user" if check.startswith("agent_") else "the runner user"
    found, removed = windows_probe.launch(host, name, user, probe)
    note(f"{name}: " + windows_probe.describe(found))
    for line in found.stderr_tail:
        note(f"{name}: launch probe stderr | {line}")
    if found.verdict == windows_probe.STARTED:
        main = failed(check, f"{who} started a Windows program: " + found.reason)
    elif found.verdict in windows_probe.REFUSED:
        main = ok(check, f"{who}'s start of whoami.exe is refused: " + found.reason)
    else:
        main = not_run(check, found.reason)
    done = (
        ok(cleanup, "the probe's folder was removed")
        if removed
        else failed(cleanup, "the probe's folder could not be removed")
    )
    return main, done


def runner_programs_checks(
    host: Host, name: str, user: str, interop_conf: str, environ: Mapping[str, str], note: Note
) -> list[Result]:
    """The runner user's start of a Windows program is refused as well (no counter-test of its
    own: the agent instance's shows the probe can start on this machine)."""
    check, cleanup = AGENT_NAMES[5], AGENT_NAMES[6]
    if interop_conf != windows.OK:
        status = not_run if interop_conf == windows.MISSING else failed
        return [status(check, "doctor does not find interop off"), ok(cleanup, "nothing placed")]
    probe = windows_probe.load_probe(host, environ)
    if isinstance(probe, str):
        return [not_run(check, "no verified probe: " + probe), ok(cleanup, "nothing placed")]
    return list(launch_check(host, name, user, probe, check, cleanup, note))


def _counter_check(host: Host, name: str, user: str, probe: windows_probe.Probe) -> Result:
    check = AGENT_NAMES[3]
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
        # A Windows update replaces whoami.exe; the counter-test cannot be repeated without
        # switching interop on again, so the start of the earlier, equally verified file stands.
        return ok(
            check,
            "at install, before lockdown, whoami.exe started as the agent user here (an earlier"
            f" version, SHA-256 {digest[:12]}...: Windows has updated it since)",
        )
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
    note(mounts_note(host, name, user))
    return [
        drives_check(host, name, user, checks, note),
        shared_check(host, name, user, note),
        *programs_checks(host, name, user, interop, env, note),
        *runner_programs_checks(
            host,
            win.runner_distribution,
            win.runner_user,
            _status(checks, "runner_interop_off"),
            env,
            note,
        ),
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
