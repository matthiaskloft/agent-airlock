"""The commands of a vault that run inside the runner instance: `airlock vault-hold <label>` as
root and `airlock vault-try-inside <label>` as the runner user (agent_airlock/vault_hold.py).
The launcher on the Windows side starts both; a person does not."""

from __future__ import annotations

import os
import select
import signal
import sys
import time

from agent_airlock import owner, vault_hold
from agent_airlock.config import OwnerSettings, Vault, owner_config

POLL_SECONDS = 5.0
MAX_LINE = 100


def _say(line: str) -> None:
    """A line to the launcher. One that has gone changes nothing of what is done here."""
    try:
        print(line, flush=True)
    except OSError:
        sys.stdout = open(os.devnull, "w")  # noqa: SIM115 - for the rest of the process


class Lines:
    """The launcher's words, one line each, with a limit counted by the wall clock: a computer
    that slept does not stretch it."""

    def __init__(self, fd: int = 0) -> None:
        self.fd = fd
        self.held = b""

    def read(self, seconds: float) -> str | None:
        """The next line, or None at the end of the input or when the time is up."""
        deadline = time.time() + seconds
        while b"\n" not in self.held:
            left = deadline - time.time()
            if left <= 0 or len(self.held) > MAX_LINE:
                return None
            ready, _, _ = select.select([self.fd], [], [], min(left, POLL_SECONDS))
            if not ready:
                continue
            data = os.read(self.fd, MAX_LINE)
            if not data:
                return None
            self.held += data
        line, _, self.held = self.held.partition(b"\n")
        return line.decode("ascii", "replace")


def _found(label: str) -> tuple[OwnerSettings, Vault] | str:
    """The settings of the runner instance's own trusted copy and the vault named, or a code."""
    state = owner.state()
    if state.settings is None:
        return "settings"
    if state.settings.windows is None:
        return "not_runner_host"
    found = state.settings.vault(label)
    return "unknown_vault" if found is None else (state.settings, found)


def _signals() -> tuple[int, ...]:
    return (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)  # type: ignore[attr-defined,unused-ignore]


def _ignore_signals() -> None:
    for each in _signals():
        signal.signal(each, signal.SIG_IGN)


def _interrupt_once() -> None:
    """A signal ends what is being done, so that the closing runs; no later one cuts the
    closing short."""

    def interrupt(number: int, _frame: object) -> None:
        _ignore_signals()
        raise KeyboardInterrupt(number)

    for each in _signals():
        signal.signal(each, interrupt)


def hold(label: str) -> int:
    if sys.platform == "win32" or os.geteuid() != 0:
        _say("error not_runner_host")
        return 1
    found = _found(label)
    if isinstance(found, str):
        _say(f"error {found}")
        return 1
    settings, vault_found = found
    assert settings.windows is not None
    system = vault_hold.System()
    try:
        user = system.user(settings.windows.runner_user)
    except vault_hold.HoldError as err:
        _say(f"error {err}")
        return 1
    _interrupt_once()
    wait = settings.maximum.time_limit + vault_hold.MARGIN_SECONDS
    return vault_hold.serve(
        system, vault_found, user, wait, Lines().read, _say, closing=_ignore_signals
    )


def try_inside(label: str) -> int:
    found = _found(label)
    if isinstance(found, str):
        _say(f"error {found}")
        return 1
    settings, vault_found = found
    # The run lock lies in the runner user's runtime folder: a caller that names another folder
    # would take another lock.
    if sys.platform == "win32" or os.environ.get("XDG_RUNTIME_DIR") != f"/run/user/{os.getuid()}":
        _say("error not_runner_host")
        return 1
    return vault_hold.use(vault_hold.System(), owner_config(settings), vault_found, _say)
