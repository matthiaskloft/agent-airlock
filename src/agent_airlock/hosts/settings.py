"""`airlock settings`: create the owner's settings file, or change it on an installed host
(docs/formats.md, section 1.4). Run by the owner; a dry run unless --apply.

On a plain Linux machine there is one file. On Windows there are two copies: the machine's own,
which the launcher reads, and the one in the runner instance, which the gate reads. A change goes
in this order, so that whatever stops it leaves a state that is named and that running the same
command again completes:

1. everything that can refuse is asked first, and the new Windows file is written beside the old
   one (this is where a window that is not elevated fails);
2. the ledger says that the change is begun;
3. the runner's copy is replaced in one step (from here the gate uses the new settings);
4. the Windows file is replaced in one step;
5. the ledger says that the change is done.

Each file is always one whole file, the old or the new. After a stop the ledger holds `begun` only,
which `airlock doctor` reports, beside the copies if they differ.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass

from agent_airlock import owner, pins, zone
from agent_airlock.config import NO_LINUX, NO_WINDOWS, ConfigError, OwnerSettings
from agent_airlock.hosts import linux, windows
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.linux import Target
from agent_airlock.hosts.linux_install import trusted_steps
from agent_airlock.hosts.plan import EXIT_OK, EXIT_REFUSED, EXIT_USAGE, Step, run_steps

Out = Callable[[str], None]
AGAIN = "run the same command again to finish the change"


@dataclass(frozen=True)
class Installed:
    """The runner host as it is: whether there is one, and its copy of the owner's settings."""

    exists: bool
    data: bytes | None = None
    settings: OwnerSettings | None = None


class CannotTellError(Exception):
    """The runner host could not be read: nothing is assumed. The message is a fixed text."""


def installed(target: Target, host: Host) -> Installed:
    """Read the runner host. Raises CannotTellError."""
    if target.instance:
        names = windows.listed_names(lambda argv: host.run(list(argv)))
        if names is None:
            raise CannotTellError("the list of WSL instances cannot be read")
        if target.instance.lower() not in {n.lower() for n in names}:
            return Installed(False)
    # sudo or wsl.exe refusing gives exit code 1, which `test` would give for "not there".
    if host.run(list(target.root("true"))).returncode != 0:
        raise CannotTellError("no command can be run as root on the runner host")
    exists = True
    if not target.instance:
        code = host.run(list(target.root("test", "-e", linux.OUTPUT_UNIT_PATH))).returncode
        if code not in (0, 1):
            raise CannotTellError("the runner host cannot be read")
        exists = code == 0
        if not exists:  # one file, no ledger yet: it is simply replaced
            return Installed(False)
    code = host.run(list(target.root("test", "-e", owner.LINUX_PATH))).returncode
    if code == 1:
        return Installed(exists)
    done = host.run(list(target.root("cat", owner.LINUX_PATH)))
    if code != 0 or done.returncode != 0:
        raise CannotTellError("the runner host's owner settings cannot be read")
    try:
        return Installed(exists, done.stdout, owner.parse(done.stdout))
    except ConfigError:
        raise CannotTellError("the runner host's owner settings are not valid") from None


def replace_steps(target: Target, data: bytes) -> list[Step]:
    """Replace the runner host's copy in one step (a rename). The new file is made empty and
    root's alone first, so that no other account ever has it open for writing."""
    new = owner.LINUX_PATH + ".new"
    where = target.instance
    return [
        Step(
            "make an empty file beside the owner settings, root's alone",
            target.root("install", "-m", "0600", "-o", "root", "-g", "root", "/dev/null", new),
            where,
        ),
        Step(
            "write the new owner settings there",
            target.root("dd", f"of={new}", "conv=fsync", "status=none"),  # on disk before the mv
            where,
            stdin=data,
            writes=new,
        ),
        Step("let everyone read it", target.root("chmod", "0644", new), where),
        Step(
            "put it in the place of the old one",
            target.root("mv", "-T", "-f", new, owner.LINUX_PATH),
            where,
        ),
    ]


def show_change(old: OwnerSettings | None, new: OwnerSettings, out: Out) -> None:
    """Old and new values. Text from the files is indented, as everywhere."""
    if old is None:
        out("the owner settings to create:")
        for name, value in owner.values(new):
            out(f"  {name} = {value}")
        return
    changes = owner.changed(old, new)
    if not changes:
        out("no value changes, only the text of the file (its comments or layout)")
        return
    total = len({name for name, _ in (*owner.values(old), *owner.values(new))})
    out(f"{len(changes)} of {total} values change (now -> new):")
    for name, before, after in changes:
        out(f"  {name}: {before} -> {after}")
    out(
        "an approval given under the old settings no longer counts where a value it binds"
        " changes: `check` refuses it, and it has to be asked for again"
    )


def _vault_refusal(
    here: OwnerSettings | None,
    runner: OwnerSettings | None,
    new: OwnerSettings,
    asked: Callable[[str], int] | None,
) -> str | None:
    """Why the vault tables hold the change back, or None. A label that stays keeps its id and
    whether its data is invented; and nothing changes while a disk file of a vault in force is
    attached, since a vault taken out of the settings while open would be one no command knows."""
    in_force = [vault for old in (here, runner) if old is not None for vault in old.vaults]
    for vault in in_force:
        kept = new.vault(vault.label)
        if kept is not None and (kept.id, kept.simulated) != (vault.id, vault.simulated):
            return (
                f"vault_identity: vault.{vault.label}.id and .simulated are not changed; give"
                " another disk another label"
            )
    if in_force and asked is None and sys.platform == "win32":
        from agent_airlock.hosts.windows_disk import open_error

        asked = open_error
    if asked is not None:
        from agent_airlock.hosts.windows_disk import IN_USE

        for vault in in_force:
            error = asked(vault.file)
            if error in IN_USE:
                return (
                    f"vault_attached: the disk file of vault {vault.label} is attached or in"
                    " use; close what has it first"
                )
            # A file that cannot be opened for another reason does not keep its vault in the
            # settings: taking the vault out stays possible.
            if error and new.vault(vault.label) is not None:
                return (
                    f"vault_file_unreadable: the disk file of vault {vault.label} cannot be"
                    f" opened (Windows error {error}); put that right, or take the vault out of"
                    " the settings"
                )
    return None


def change(
    host: Host,
    target_of: Callable[[OwnerSettings], Target],
    data: bytes,
    by: str,
    out: Out,
    ask: Callable[[str], str],
    *,
    apply: bool,
    disk_error: Callable[[str], int] | None = None,
) -> int:
    """`airlock settings`. 0 done or nothing to do, 1 refused, 2 stopped part-way."""
    try:
        new = owner.parse(data)
    except ConfigError as err:
        out(f"refused: the draft: {err}")
        return EXIT_REFUSED
    on_windows = sys.platform == "win32"
    if (new.windows if on_windows else new.linux) is None:
        out(f"refused: the draft: {NO_WINDOWS if on_windows else NO_LINUX}, which this host needs")
        return EXIT_REFUSED
    here = owner.state()
    if here.settings is not None and not on_windows and here.settings.linux is None:
        out("refused: these are a Windows host's settings; change them there")
        return EXIT_REFUSED
    if here.status == owner.WRONG:
        out("refused: " + here.note())
        out("nothing is overwritten or repaired: put it right by hand, as administrator")
        return EXIT_REFUSED
    # The host is found by the names in force; before there are any, by the draft's.
    target = target_of(here.settings if here.settings is not None else new)
    try:
        runner = installed(target, host)
    except CannotTellError as err:
        if here.data is not None:
            out(f"refused: {err}; nothing was changed")
            return EXIT_REFUSED
        # Creating the file before install, perhaps before WSL is there: no installed gate
        # changes by it, and install and doctor compare the two copies later.
        out(f"note: {err}; the file is only created here")
        runner = Installed(False)
    if here.data == data and runner.data in (None, data):
        out(f"owner settings: {here.path} is in place with exactly this content; kept")
        if apply and runner.exists and runner.data is not None:
            return _close(host, target, by, out)  # a change that stopped before its last step
        return EXIT_OK
    if runner.exists:
        held = sorted(
            {
                name
                for old in (here.settings, runner.settings)
                if old is not None
                for name, _, _ in owner.changed(old, new)
                if owner.tied(name)
            }
        )
        if held:
            out(f"refused: {', '.join(held)}: the installation was made from it")
            out("changing it needs a new installation (docs/formats.md, section 1.4)")
            return EXIT_REFUSED
    in_force = runner.settings if runner.settings is not None else here.settings
    held_back = _vault_refusal(here.settings, runner.settings, new, disk_error)
    if held_back is not None:
        out(f"refused: {held_back}; nothing was changed")
        return EXIT_REFUSED
    show_change(in_force, new, out)
    out(f"file: {here.path}")
    out(f"now SHA-256 {pins.digest(here.data) if here.data is not None else 'none'}")
    out(f"new SHA-256 {pins.digest(data)}")
    if runner.data is None:
        out("no runner host has owner settings yet: nothing is recorded in a ledger")
    elif here.data is None:
        out("this machine has no such file, but the runner host has one: it is written here too")
    elif here.data != runner.data:
        out("the runner host's copy differs from this file: an earlier change was interrupted, or"
            " one of them was changed by hand")  # fmt: skip
    if not apply:
        out("settings: dry run; nothing is changed. Add --apply to make the change.")
        return EXIT_OK
    try:
        typed = ask(f"Type the file's name to apply ({owner.FILE_NAME}): ")
    except EOFError:
        typed = ""
    if typed.strip() != owner.FILE_NAME:
        out("refused: the confirmation did not match; nothing was changed")
        return EXIT_REFUSED
    code = _apply(host, target, here, runner, data, by, out)
    if code != EXIT_OK:
        return code
    after = owner.state()
    if after.status != owner.OK or after.data != data:
        out("refused: the file was written but does not read back as the new settings")
        return EXIT_REFUSED
    out(f"settings: done; {after.path} is in force")
    return EXIT_OK


def _apply(
    host: Host,
    target: Target,
    here: owner.OwnerState,
    runner: Installed,
    data: bytes,
    by: str,
    out: Out,
) -> int:
    on_windows = sys.platform == "win32"
    if on_windows:
        from agent_airlock.hosts import windows_pins
    # On Windows the machine's own file and the runner's are two; on Linux they are one.
    windows_file = on_windows and here.data != data
    # Without a copy in the runner host nothing can fail later: the file is created at once.
    # Otherwise it is staged, also where this machine's file is missing.
    created = here.data is None and runner.data is None
    if runner.data is not None:
        ready = host.run(list(target.as_user(linux.LAUNCHER, "ledger-verify", zone.LEDGER_PATH)))
        if ready.returncode != 0:
            out("refused: the ledger does not verify, so the change cannot be recorded")
            _relay(ready, out)
            return EXIT_REFUSED
    if windows_file:
        try:
            if created:
                windows_pins.create(data, owner.FILE_NAME)
            else:
                windows_pins.stage(data, owner.FILE_NAME)
        except pins.PinsError as err:
            out(f"refused: owner settings: {err}: {pins.reason(str(err), owner.FILE_NAME)}")
            return EXIT_REFUSED
    if runner.data is not None and runner.data != data:
        recorded = host.run(
            list(
                target.as_user(
                    linux.LAUNCHER, "settings-record", "--sha256", pins.digest(data),
                    "--size", str(len(data)), "--previous", pins.digest(runner.data), "--by", by,
                )
            )
        )  # fmt: skip
        _relay(recorded, out)
        if recorded.returncode != 0:
            if windows_file and not created:
                windows_pins.discard(owner.FILE_NAME)
            out("refused: the change could not be recorded; the settings in force are the old ones")
            return EXIT_REFUSED
        done = run_steps(replace_steps(target, data), host, out)
        if done.code != EXIT_OK:
            out(done.message)
            out(f"the ledger says begun, not done; {AGAIN}")
            return EXIT_USAGE
    elif not on_windows:
        done = run_steps(
            trusted_steps(target, [(owner.LINUX_PATH, data, "write the owner settings")])
            if created
            else replace_steps(target, data),
            host,
            out,
        )
        if done.code != EXIT_OK:
            out(done.message)
            return done.code
    if windows_file and not created:
        try:
            windows_pins.commit(owner.FILE_NAME)
        except pins.PinsError:
            out(f"failed: {here.path} could not be replaced; the runner host has the new settings")
            out(AGAIN)
            return EXIT_USAGE
    return EXIT_OK if runner.data is None else _close(host, target, by, out)


def _close(host: Host, target: Target, by: str, out: Out) -> int:
    """The last step: the runner host says in the ledger how the open change ended, if one is.
    First its folder is written to disk, so that `done` never outlives the rename."""
    synced = host.run(list(target.root("sync", pins.LINUX_DIR)))
    if synced.returncode != EXIT_OK:
        out(f"the runner host's folder could not be written to disk; {AGAIN}")
        return EXIT_USAGE
    closed = host.run(list(target.as_user(linux.LAUNCHER, "settings-close", "--by", by)))
    _relay(closed, out)
    if closed.returncode != EXIT_OK:
        out(f"the ledger does not say yet that the change is done; {AGAIN}")
        return EXIT_USAGE
    return EXIT_OK


def _relay(done: windows.CommandResult, out: Out) -> None:
    for line in (done.stdout + done.stderr).decode("utf-8", "replace").splitlines()[-10:]:
        out(f"  | {line}")


__all__ = ["CannotTellError", "Installed", "change", "installed", "replace_steps", "show_change"]
