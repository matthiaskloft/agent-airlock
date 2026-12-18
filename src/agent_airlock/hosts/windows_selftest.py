"""`selftest` for a Windows host: proves the rooms behave after `install`. Run by the owner.

The agent instance checks run here; the container, gate and ledger checks come from
`agent_airlock.selftest`, with the container started inside the runner instance.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from agent_airlock import selftest as checks_mod
from agent_airlock.config import Config
from agent_airlock.hosts import windows
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.windows import CommandResult
from agent_airlock.selftest import Result, failed, ok

WSL = "wsl.exe"
BINFMT = "/proc/sys/fs/binfmt_misc"
_INTEROP_ENTRY = re.compile(r"WSLInterop[A-Za-z0-9_-]{0,32}", re.ASCII)
# Windows programs every Windows host has; started by name, as an agent would try.
WINDOWS_PROGRAMS: tuple[tuple[str, ...], ...] = (
    ("cmd.exe", "/c", "exit", "0"),
    ("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "exit 0"),
)


def _as(name: str, user: str, *command: str) -> list[str]:
    return [WSL, "-d", name, "-u", user, "--", *command]


def _status(checks: Sequence[windows.Check], name: str) -> str:
    for check in checks:
        if check.name == name:
            return check.status
    return windows.WRONG


def agent_checks(config: Config, host: Host, checks: Sequence[windows.Check]) -> list[Result]:
    """The agent instance sees no Windows drive and cannot start Windows programs."""
    win = config.windows
    name, user = win.agent_distribution, win.agent_user
    results: list[Result] = []

    if (
        _status(checks, "agent_drives_not_mounted") == windows.OK
        and _status(checks, "agent_automount_off") == windows.OK
    ):
        results.append(
            ok("agent_no_windows_drives", "automount is off and no drive is mounted (doctor)")
        )
    else:
        results.append(
            failed("agent_no_windows_drives", "doctor finds automount on or a drive mounted")
        )

    # The instance must run commands at all, or a failure to start a program proves nothing.
    if host.run(_as(name, user, "true")).returncode != 0:
        results.append(
            failed("agent_no_windows_programs", "no command can be run as the agent user")
        )
        return results
    if _status(checks, "agent_interop_off") != windows.OK:
        results.append(failed("agent_no_windows_programs", "wsl.conf does not switch interop off"))
        return results
    for program in WINDOWS_PROGRAMS:
        if host.run(_as(name, user, *program)).returncode == 0:
            results.append(failed("agent_no_windows_programs", "a Windows program started"))
            return results
    reason = _binfmt_interop_off(host, name, user)
    if reason is not None:
        results.append(failed("agent_no_windows_programs", reason))
    else:
        results.append(
            ok(
                "agent_no_windows_programs",
                "starting Windows programs fails and no interop handler is enabled",
            )
        )
    return results


def _binfmt_interop_off(host: Host, name: str, user: str) -> str | None:
    """None if the kernel has no enabled WSL interop handler, else the reason."""
    listing = host.run(_as(name, user, "ls", "-A", BINFMT))
    if listing.returncode != 0:
        return "the binfmt_misc handlers cannot be listed"
    try:
        entries = listing.stdout.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return "the binfmt_misc listing cannot be read"
    for entry in entries:
        if not entry.startswith("WSLInterop"):
            continue
        if _INTEROP_ENTRY.fullmatch(entry) is None:
            return "a binfmt_misc entry has an unexpected name"
        state = host.run(_as(name, user, "cat", f"{BINFMT}/{entry}"))
        if state.returncode != 0:
            return "a WSL interop handler cannot be read"
        try:
            first = state.stdout.decode("utf-8").splitlines()[:1]
        except UnicodeDecodeError:
            return "a WSL interop handler cannot be read"
        if first != ["disabled"]:
            return "a WSL interop handler is enabled"
    return None


def selftest(config: Config, host: Host, image_digest: str, secret: str) -> list[Result]:
    """All checks, in a fixed order. Every check that cannot be made fails."""

    def run(argv: Sequence[str]) -> CommandResult:
        return host.run(list(argv))

    checks = windows.doctor(config.windows, run)
    results = agent_checks(config, host, checks)
    win = config.windows
    if _status(checks, "runner_podman_rootless") != windows.OK:
        names = ("container_no_network", "container_unprivileged", "container_secret_export")
        results += [failed(n, "doctor finds no rootless podman in the runner") for n in names]
        planted = None
    else:
        prefix = [WSL, "-d", win.runner_distribution, "-u", win.runner_user, "--"]
        container_results, planted = checks_mod.container_checks(
            config, host, prefix, image_digest, secret
        )
        results += container_results
    for result in checks_mod.gate_checks(config.export, secret, planted):
        if planted is None and result.name == "secret_not_in_refusal_or_ledger":
            # Without an export from the data zone the check was made on a stand-in: not enough.
            result = failed(result.name, "no export was written in the data zone")
        results.append(result)
    return results
