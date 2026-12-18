"""`selftest` for a Windows host: proves the rooms behave after `install`. Run by the owner.

The agent instance checks run here; the container, gate and ledger checks come from
`agent_airlock.selftest`, with the container started inside the runner instance. Every command
inside an instance is started with `--exec`: no shell of the instance reads it.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from agent_airlock import selftest as checks_mod
from agent_airlock.config import Config
from agent_airlock.hosts import windows
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.windows import CommandResult
from agent_airlock.selftest import Result, failed, not_run, ok

WSL = "wsl.exe"
BINFMT = "/proc/sys/fs/binfmt_misc"
_ENTRY = re.compile(r"[A-Za-z0-9_.-]{1,64}", re.ASCII)
_INTEROP_ENTRY = re.compile(r"WSLInterop[A-Za-z0-9_-]{0,32}", re.ASCII)


def _as(name: str, user: str, *command: str) -> list[str]:
    return [WSL, "-d", name, "-u", user, "--exec", *command]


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


def agent_checks(config: Config, host: Host, checks: Sequence[windows.Check]) -> list[Result]:
    """The agent instance sees no Windows drive and has no way to start Windows programs."""
    win = config.windows
    name, user = win.agent_distribution, win.agent_user
    results: list[Result] = []

    drives = _status(checks, "agent_drives_not_mounted")
    automount = _status(checks, "agent_automount_off")
    if drives == windows.OK and automount == windows.OK:
        # doctor's ok needs /mnt listed and /proc/mounts read: positive evidence.
        results.append(
            ok("agent_no_windows_drives", "automount is off and no drive is mounted (doctor)")
        )
    elif windows.MISSING in (drives, automount):
        results.append(not_run("agent_no_windows_drives", "doctor could not look (missing)"))
    else:
        results.append(
            failed("agent_no_windows_drives", "doctor finds automount on or a drive mounted")
        )

    results.append(_programs_check(host, name, user, _status(checks, "agent_interop_off")))
    return results


def _programs_check(host: Host, name: str, user: str, interop_conf: str) -> Result:
    """No WSL interop handler is active in the kernel, and wsl.conf switches interop off.

    No Windows program is started: with drives unmounted and the Windows path not appended,
    starting one by name fails whether or not interop works, which would prove nothing.
    """
    check = "agent_no_windows_programs"
    if interop_conf == windows.MISSING:
        return not_run(check, "doctor could not read wsl.conf")
    if interop_conf != windows.OK:
        return failed(check, "wsl.conf does not switch interop off")
    listing = host.run(_as(name, user, "ls", "-A", BINFMT))
    if listing.returncode != 0:
        return not_run(check, "the binfmt_misc handlers cannot be listed")
    try:
        entries = listing.stdout.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return not_run(check, "the binfmt_misc listing cannot be read")
    if "status" not in entries or "register" not in entries:
        # binfmt_misc is not mounted here, but its handlers are kernel-wide on the virtual
        # machine all instances share: nothing can be concluded.
        return not_run(check, "binfmt_misc is not mounted in the agent instance")
    if any(_ENTRY.fullmatch(e) is None for e in entries):
        return not_run(check, "a binfmt_misc entry has an unexpected name")
    state = _first_line(host, _as(name, user, "cat", f"{BINFMT}/status"))
    if state == "disabled":
        return ok(check, "wsl.conf switches interop off and binfmt_misc is disabled")
    if state != "enabled":
        return not_run(check, "the binfmt_misc status cannot be read")
    for entry in entries:
        if not entry.startswith("WSLInterop"):
            continue
        if _INTEROP_ENTRY.fullmatch(entry) is None:
            return not_run(check, "a WSL interop entry has an unexpected name")
        handler = _first_line(host, _as(name, user, "cat", f"{BINFMT}/{entry}"))
        if handler == "enabled":
            return failed(check, "a WSL interop handler is enabled in the kernel")
        if handler != "disabled":
            return not_run(check, "a WSL interop handler cannot be read")
    return ok(check, "wsl.conf switches interop off and no WSL interop handler is enabled")


def selftest(config: Config, host: Host, image_digest: str, secret: str) -> list[Result]:
    """All checks, in a fixed order. A check that cannot be made is not_run, never ok."""

    def run(argv: Sequence[str]) -> CommandResult:
        return host.run(list(argv))

    checks = windows.doctor(config.windows, run)
    results = agent_checks(config, host, checks)
    win = config.windows
    planted: bytes | None = None
    if _status(checks, "runner_podman_rootless") != windows.OK:
        reason = "doctor finds no rootless podman in the runner"
        results += [not_run(n, reason) for n in checks_mod.CONTAINER_NAMES]
    else:
        prefix = _as(win.runner_distribution, win.runner_user)
        container_results, planted = checks_mod.container_checks(
            config, host, prefix, image_digest, secret
        )
        results += container_results
    for result in checks_mod.gate_checks(config.export, secret, planted):
        if planted is None and result.name == "secret_not_in_refusal_or_ledger":
            # Without an export from the data zone the check was made on a stand-in: not enough.
            result = not_run(result.name, "no export was written in the data zone")
        results.append(result)
    return results
