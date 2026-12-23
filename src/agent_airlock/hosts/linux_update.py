"""`airlock update`: replace the installed kit of a runner host, and nothing it has recorded
(docs/formats.md, section 10.1). Run by the owner, never by an agent; a dry run unless apply.

`install` and `provision` never overwrite. This does, so it is built so that a stop at any point
leaves the old kit, the new kit, or a host that `doctor` reports as broken and that the same
command repairs:

1. the new environment is built beside the old one, in linux.venv_path;
2. the new environment reads the ledger: if it cannot, or a run is open, nothing is changed;
3. packages and set-uid clean-up, only what is missing (the old kit goes on working);
4. the launcher is replaced by REFUSING, and runs are looked for once more;
5. everything else is replaced, file by file, each by one rename;
6. the new launcher replaces REFUSING;
7. doctor; only if every check is ok, and nothing runs, are the old environment and wheel
   removed.

The ledger, its lock file, the kept shapes, project files and approvals, Podman's store and the
output area are read at most. No ledger entry is written: an older kit could not read a new kind.
"""

from __future__ import annotations

import io
import re
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Protocol

from agent_airlock import runner, zone
from agent_airlock.hosts import linux, linux_install
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.linux import Target
from agent_airlock.hosts.plan import (
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_USAGE,
    InstallRefusedError,
    Outcome,
    Plan,
    Step,
    print_steps,
    run_steps,
    write_new,
)
from agent_airlock.hosts.windows import FIXED_PATH, OK, Check, owned_probe

Out = Callable[[str], None]

# The launcher while the kit is being switched: it runs nothing, so no command meets a kit that
# is half the old and half the new one, and doctor finds `kit_installed` wrong.
REFUSING = (
    b"#!/bin/sh\n"
    b"# Written by agent-airlock update. It was stopped before the new kit was in place.\n"
    b"echo 'refused: an update of the kit is unfinished; run airlock update --apply again'"
    b" >&2\n"
    b"exit 1\n"
)

# Run with a kit's own Python (-I -c) as the runner user: whether that kit verifies the ledger,
# and whether a run or a change of the settings is open in it. Kits without such entries have no
# function for them, and their ledgers cannot hold one.
CHECK_SCRIPT = """\
import sys
from pathlib import Path
from agent_airlock import ledger
try:
    entries = ledger.verify(Path(sys.argv[1]))
except ledger.LedgerError as error:
    print("unreadable", error)
    raise SystemExit(1)
for name, look in (("run", "open_run"), ("settings", "open_change")):
    found = getattr(ledger, look, None)
    print(name, "open" if found is not None and found(entries) else "none")
"""

_LIVE = re.compile(rb'(/opt/airlock/venv(?:-[0-9a-f]{16})?)/bin/airlock "\$@"\n')
_VENV = re.compile(r"/opt/airlock/venv(?:-[0-9a-f]{16})?", re.ASCII)
_VERSION = re.compile(r"[0-9]{1,8}(?:\.[0-9]{1,8}){0,5}", re.ASCII)

BUSY = "a run or a preview is in progress (the run lock is held, or a run's container exists)"


class Parts(Protocol):
    """What differs between a plain Linux machine and a Windows host."""

    def agent_steps(self, unfinished: bool) -> list[Step]:
        """Steps for the parts of the kit outside the runner host (the agent instance)."""
        ...

    def checks(self) -> tuple[Check, ...]:
        """The doctor's checks that must all be ok after the switch."""
        ...


@dataclass(frozen=True)
class LocalParts:
    """A plain Linux machine."""

    target: Target
    host: Host
    expected: linux.Expected

    def agent_steps(self, unfinished: bool) -> list[Step]:
        return []

    def checks(self) -> tuple[Check, ...]:
        return linux.doctor(self.target, lambda argv: self.host.run(list(argv)), self.expected)


@dataclass(frozen=True)
class State:
    """The installed kit, as read before anything is planned."""

    wheel: str
    sha256: str
    live: str | None  # the environment the launcher runs; None if it names none
    launcher: bytes

    @property
    def unfinished(self) -> bool:
        return self.launcher == REFUSING


@dataclass
class UpdatePlan:
    state: State
    build: bool
    venv: str  # the environment the launcher runs afterwards
    base: Plan
    build_steps: list[Step] = field(default_factory=list)
    switch_steps: list[Step] = field(default_factory=list)
    uid: int = 0
    home: str = ""

    @property
    def changes(self) -> bool:
        return self.build or bool(self.switch_steps)


def release(version: str) -> tuple[int, ...] | None:
    """A version of plain numbers as a tuple that compares (1.2 == 1.2.0), or None."""
    if _VERSION.fullmatch(version) is None:
        return None
    parts = [int(p) for p in version.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def version_note(old: str, new: str, *, allow_older: bool) -> str | None:
    """What to say about the two versions; raises for a downgrade the owner did not ask for."""
    before, after = release(old), release(new)
    if old == new:
        return f"both are version {new}: which of two builds is older cannot be told"
    if before is not None and after is not None and after >= before:
        return None
    what = "cannot be compared with" if before is None or after is None else "is older than"
    if not allow_older:
        raise InstallRefusedError(
            f"version {new} {what} the installed {old}; an older kit may not understand newer"
            " ledger entries. Add --allow-older if you mean it"
        )
    return f"version {new} {what} the installed {old} (--allow-older)"


def _sources(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as wheel:
        return {
            name: wheel.read(name).replace(b"\r\n", b"\n")
            for name in wheel.namelist()
            if name.startswith("agent_airlock/") and name.endswith(".py")
        }


def checkout_problem(wheel: str, data: bytes | None, version: str, package: Path) -> str | None:
    """Why this checkout (its `version`, its `package` folder) and the pinned wheel are not the
    same, or None. The files of the agent instance and the unit files come from the checkout, the
    kit from the wheel: they must be of one version. `data` is the wheel's bytes, if it was
    given; then the sources are compared as well, since two builds can share a version."""
    pinned = linux.wheel_version(wheel)
    again = "check out the commit the pinned wheel was built from, or pin a wheel built from this"
    if pinned != version:
        return f"the pinned kit is version {pinned}, this checkout is {version}; {again}"
    if data is None:
        return None
    try:
        theirs = _sources(data)
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return "the pinned wheel cannot be read as a wheel"
    ours = {
        "agent_airlock/" + path.relative_to(package).as_posix(): path.read_bytes().replace(
            b"\r\n", b"\n"
        )
        for path in package.rglob("*.py")
    }
    if ours != theirs:
        return f"the pinned wheel was not built from this checkout; {again}"
    return None


def _exists(target: Target, host: Host, path: str, flag: str = "-e") -> bool:
    code = host.run(list(target.root("test", flag, path))).returncode
    if code not in (0, 1):
        raise InstallRefusedError(f"cannot check whether {path} exists")
    return code == 0


def _cat(target: Target, host: Host, path: str) -> bytes | None:
    """The bytes of a file of the host, None if nothing is at the path."""
    if not _exists(target, host, path):
        return None
    done = host.run(list(target.root("cat", path)))
    if done.returncode != 0:
        raise InstallRefusedError(f"{path} exists but cannot be read")
    return done.stdout


def check_folders(target: Target, host: Host, folders: Sequence[str]) -> None:
    """Raise unless each of these folders that exists is a folder (no link) of root's that no
    other account may write to: root writes files into them by name."""
    for folder in folders:
        done = host.run(
            list(
                target.root(
                    "find", folder, "-maxdepth", "0", "(", "!", "-type", "d",
                    "-o", "!", "-user", "root", "-o", "-perm", "/022", ")", "-print",
                )
            )
        )  # fmt: skip
        if done.returncode == 1 and not _exists(target, host, folder):
            continue  # it is made, root's, before anything is written into it
        if done.returncode != 0 or done.stdout != b"":
            where = f" in {target.instance}" if target.instance else ""
            raise InstallRefusedError(
                f"{folder}{where} is not a folder of root's that only root can write to; find"
                " out why before anything is written there as root (what to do:"
                " docs/install-linux.md and docs/install-windows.md, updating)"
            )


def folders_to(paths: Sequence[str]) -> tuple[str, ...]:
    """Every folder from "/" down to those the paths lie in: whoever may write to one of them
    can put another file or folder in place of what lies below."""
    return tuple(sorted({str(folder) for path in paths for folder in PurePosixPath(path).parents}))


# Every folder of the runner host that an update writes into, and every folder above it.
ROOT_FOLDERS = folders_to(
    (
        linux.DELEGATE_PATH,
        linux.OUTPUT_UNIT_PATH,
        linux.PINS_PATH,
        linux.KIT_PIN_PATH,
        linux.LAUNCHER,
        f"{linux.WHEEL_DIR}/wheel",  # the wheel and, above it, the environments
    )
)


def read_state(target: Target, host: Host, settings: linux_install.Settings) -> State:
    """The installed kit. Raises if there is none, if it cannot be trusted, or if the runner
    host's owner settings differ from those given."""
    check_folders(target, host, ROOT_FOLDERS)
    pin = _cat(target, host, linux.KIT_PIN_PATH)
    script = _cat(target, host, linux.LAUNCHER)
    found = None if pin is None else linux.installed_kit(pin)
    if found is None or script is None:
        raise InstallRefusedError(
            "there is no installed kit to update here (install or provision sets one up)"
        )
    match = _LIVE.search(script)
    live = None if match is None else match.group(1).decode("ascii")
    owner = _cat(target, host, linux.OWNER_PATH)
    if owner is not None and owner != settings.owner_text:
        raise InstallRefusedError(
            f"{linux.OWNER_PATH} on the runner host differs from the owner settings of this"
            " machine; a change of them is recorded in the ledger: finish it with `airlock"
            " settings` first"
        )
    paths = [linux.CONFIG_DIR, linux.LAUNCHER, linux.WHEEL_DIR]
    if live is not None and _exists(target, host, live):
        paths.append(live)
    loose = host.run(list(target.root(*linux.find_loose(tuple(paths)))))
    folder = host.run(list(target.root(*owned_probe(linux.KIT_DIR, "0755", "d", "root"))))
    if loose.returncode != 0 or loose.stdout != b"" or folder.stdout == b"":
        raise InstallRefusedError(
            "a file of the installed kit is not root's alone or can be written by others; find"
            " out why before anything is done as root with it"
        )
    return State(found[0], found[1], live, script)


def _user_env(uid: int, home: str) -> tuple[str, ...]:
    return ("env", "-i", "-C", "/", f"PATH={FIXED_PATH}", f"HOME={home}",
            f"XDG_RUNTIME_DIR=/run/user/{uid}")  # fmt: skip


def check_idle(target: Target, host: Host, uid: int, home: str) -> None:
    """Raise unless no run is going: the run lock is free and no container of a run exists."""
    lock = f"/run/user/{uid}/{runner.RUN_LOCK_NAME}"
    if _exists(target, host, lock):  # nobody holds a lock on a file that does not exist
        code = host.run(list(target.as_user("flock", "--nonblock", lock, "true"))).returncode
        if code == 1:
            raise InstallRefusedError(BUSY)
        if code != 0:
            raise InstallRefusedError("the run lock cannot be looked at")
    done = host.run(
        list(
            target.as_user(
                *_user_env(uid, home),
                "podman", "ps", "--all", "--quiet", "--filter", "name=^airlock-run-",
            )
        )
    )  # fmt: skip
    if done.returncode != 0:
        raise InstallRefusedError("podman cannot say whether a run is going")
    if done.stdout.strip():
        raise InstallRefusedError(BUSY + "; after an interrupted run, `airlock clear`")


def check_ledger(target: Target, host: Host, venv: str, uid: int, home: str) -> None:
    """Raise unless the kit in `venv` verifies the ledger and nothing is open in it."""
    done = host.run(
        list(
            target.as_user(
                *_user_env(uid, home),
                f"{venv}/bin/python", "-I", "-c", CHECK_SCRIPT, zone.LEDGER_PATH,
            )
        ),
        timeout=linux_install.PIP_TIMEOUT,
    )  # fmt: skip
    if done.returncode != 0 or done.stdout not in (
        b"run none\nsettings none\n",
        b"run open\nsettings none\n",
        b"run none\nsettings open\n",
        b"run open\nsettings open\n",
    ):
        raise InstallRefusedError(f"the kit in {venv} cannot verify the ledger")
    if b"run open" in done.stdout:
        raise InstallRefusedError(
            "a run is open in the ledger; it has to end before the kit is replaced"
        )
    if b"settings open" in done.stdout:
        raise InstallRefusedError(
            "a change of the owner settings is open in the ledger; finish it with `airlock"
            " settings` first"
        )


def check_unused(target: Target, host: Host, venvs: list[str]) -> None:
    """Raise unless no process runs from any of these environments: a command of the old kit
    that has not taken the run lock yet holds neither lock nor container."""
    for venv in venvs:
        code = host.run(list(target.root("pgrep", "--full", "--", f"^{venv}/bin/"))).returncode
        if code == 0:
            raise InstallRefusedError(f"a command still runs from {venv}")
        if code != 1:
            raise InstallRefusedError(f"cannot see whether anything still runs from {venv}")


def swap(target: Target, path: str, data: bytes, mode: str, title: str) -> list[Step]:
    """Replace a file of root's in one step: the new one is written beside it, closed to
    everyone else until it is whole and on disk, and renamed over the old one."""
    new = path + ".new"
    where = target.instance
    return [
        Step(
            f"{title}: an empty file beside it, root's alone",
            target.root("install", "-m", "0600", "-o", "root", "-g", "root", "/dev/null", new),
            where,
        ),
        Step(
            f"{title}: write it",
            target.root("dd", f"of={new}", "conv=fsync", "status=none"),
            where,
            stdin=data,
            writes=new,
        ),
        Step(f"{title}: set the mode {mode}", target.root("chmod", mode, new), where),
        Step(f"{title}: put it in place", target.root("mv", "-T", "-f", new, path), where),
    ]


def _remove_venv(target: Target, venv: str, title: str) -> Step:
    assert _VENV.fullmatch(venv) is not None
    return Step(title, target.root("rm", "-rf", "--", venv), target.instance)


def build_steps(target: Target, settings: linux_install.Settings, venv: str) -> list[Step]:
    """The new environment, beside the installed one; nothing of the installed kit changes."""
    where = target.instance
    staged = f"{venv}/{settings.wheel}"
    listing = f"{settings.wheel_sha256}  {staged}\n".encode("ascii")
    wheel = [
        Step(
            f"copy the pinned wheel {settings.wheel} into it",
            write_new(target.root_prefix, staged),
            where,
            stdin=settings.wheel_data or b"",
            writes=staged,
            shown_stdin=False,
        ),
        Step(f"set the mode of {staged}", target.root("chmod", "0644", staged), where),
        Step(
            "check the copied wheel against the pin",
            target.root("sha256sum", "--check", "--strict", "--quiet", "-"),
            where,
            stdin=listing,
        ),
    ]
    return [
        *linux_install.venv_steps(target, venv, staged, wheel),
        linux_install.loose_check(target),
    ]


def _folder(target: Target, path: str, mode: str, owner: str, title: str) -> Step:
    return Step(
        title,
        target.root("install", "-d", "-m", mode, "-o", owner, "-g", owner, path),
        target.instance,
    )


def _file_steps(
    target: Target, host: Host, settings: linux_install.Settings, uid: int
) -> list[Step]:
    """The unit files and copies of the owner's files that differ from the new kit's."""
    steps: list[Step] = []
    reload = Step("reload systemd", target.root("systemctl", "daemon-reload"), target.instance)
    conf = linux.delegate_conf()
    if _cat(target, host, linux.DELEGATE_PATH) != conf:
        if not _exists(target, host, linux.DELEGATE_DIR, "-d"):
            steps.append(_folder(target, linux.DELEGATE_DIR, "0755", "root", "make its folder"))
        steps += swap(target, linux.DELEGATE_PATH, conf, "0644", "replace the delegation drop-in")
        steps.append(reload)
    gid_done = host.run(list(target.root("id", "-g", target.user)))
    gid = linux.parse_uid(gid_done.stdout) if gid_done.returncode == 0 else None
    page_done = host.run(list(target.root("getconf", "PAGESIZE")))
    page = linux.parse_uid(page_done.stdout) if page_done.returncode == 0 else None
    if gid is None or page is None:
        raise InstallRefusedError("the runner user's group or the page size cannot be read")
    size = linux.page_capped(settings.output_size, page)
    unit = linux.output_unit(size, settings.output_entries, uid, gid)
    if _cat(target, host, linux.OUTPUT_UNIT_PATH) != unit:
        # Not remounted: what lies in the output area stays; a changed line holds at the next
        # start, and doctor measures the mounted area.
        steps += swap(target, linux.OUTPUT_UNIT_PATH, unit, "0644", "replace the mount unit")
        steps.append(reload)
    copies = [
        (path, data, what)
        for path, data, what in (
            (linux.PINS_PATH, settings.pins_text, "replace the copy of the pins file"),
            (linux.OWNER_PATH, settings.owner_text, "write the copy of the owner settings"),
        )
        if _cat(target, host, path) != data
    ]
    if copies and not _exists(target, host, linux.PINS_DIR, "-d"):
        steps.append(_folder(target, linux.PINS_DIR, "0755", "root", "make the owner's folder"))
    for path, data, what in copies:
        steps += swap(target, path, data, "0644", what)
    return steps


def _folder_steps(target: Target, host: Host) -> list[Step]:
    """Make the folders of the runner user that are missing. They run before the launcher
    refuses: one that cannot be made leaves the installed kit whole."""
    steps: list[Step] = []
    for folder in linux.USER_DIRS:
        if linux_install.user_folder_missing(target, host, folder):
            steps += linux_install.user_folder_steps(target, folder, f"folder {folder}")
    return steps


def _sync(target: Target) -> Step:
    return Step("write everything to disk", target.root("sync"), target.instance, timeout=300)


def make_plan(
    target: Target,
    host: Host,
    settings: linux_install.Settings,
    parts: Parts,
    *,
    allow_older: bool,
) -> UpdatePlan:
    """Only read commands. Raises InstallRefusedError."""
    linux_install.check_settings(settings)
    base = linux_install.base_plan(target, host, settings, fresh=False, delegate=False)
    state = read_state(target, host, settings)
    old, new = linux.wheel_version(state.wheel), linux.wheel_version(settings.wheel)
    note = version_note(old, new, allow_older=allow_older)
    base.notes.append(f"installed kit: version {old}, {state.wheel}, SHA-256 {state.sha256}")
    base.notes.append(
        f"pinned kit: version {new}, {settings.wheel}, SHA-256 {settings.wheel_sha256}"
    )
    if note:
        base.notes.append(note)
    if state.unfinished:
        base.notes.append("an earlier update was stopped before its end; this one finishes it")
    uid = linux_install._user_state(target, host)
    if uid is None:
        raise InstallRefusedError(f"there is no user {target.user}: this host is not provisioned")
    home = linux._Doctor(target, lambda argv: host.run(list(argv)), settings.expected()).home()
    if home is None:
        raise InstallRefusedError(f"the home folder of {target.user} cannot be read")

    same = (state.wheel, state.sha256) == (settings.wheel, settings.wheel_sha256)
    build = (
        not same
        or state.live is None
        or not _exists(target, host, linux.entry_of(state.live), "-x")
    )
    venv = linux.venv_path(settings.wheel_sha256) if build else state.live
    assert venv is not None
    if build and venv == state.live:
        raise InstallRefusedError(
            f"{venv}, which the launcher runs, is damaged; it is not rebuilt in place. Remove"
            " the kit by hand and provision again (docs/install-linux.md, removal)"
        )
    plan = UpdatePlan(state, build, venv, base, uid=uid, home=home)

    check_idle(target, host, uid, home)
    if state.live is not None and _exists(target, host, linux.entry_of(state.live), "-x"):
        check_ledger(target, host, state.live, uid, home)  # early: the dry run says it too

    if build:
        linux_install.leftover_venv(target, host, venv)  # refused if it is not root's folder
        plan.build_steps = build_steps(target, settings, venv)
    base.steps += _folder_steps(target, host)
    steps = _file_steps(target, host, settings, uid)
    steps += parts.agent_steps(state.unfinished)
    pin = linux.kit_pin(settings.wheel, settings.wheel_sha256)
    script = linux.launcher(venv)
    if build or steps or state.launcher != script:
        if build:
            wheel = f"{linux.WHEEL_DIR}/{settings.wheel}"
            steps.append(
                Step(
                    "put the new wheel among the wheels",
                    target.root("mv", "-T", "-f", f"{venv}/{settings.wheel}", wheel),
                    target.instance,
                )
            )
        steps += swap(target, linux.KIT_PIN_PATH, pin, "0644", "record the installed kit")
        plan.switch_steps = [
            _sync(target),
            *steps,
            _sync(target),
            *swap(target, linux.LAUNCHER, script, "0755", "install the new launcher"),
            _sync(target),
        ]
    return plan


def refusing_steps(target: Target) -> list[Step]:
    return swap(target, linux.LAUNCHER, REFUSING, "0755", "make the launcher refuse")


KEPT = (
    "kept, not written: the ledger and its lock file, kept shapes, project files, approvals,"
    " Podman's images, the output area"
)


def show(plan: UpdatePlan, target: Target, out: Out) -> None:
    for note in plan.base.notes:
        out(f"checked: {note}")
    out(KEPT)
    if not plan.changes:
        out("nothing of the kit has to be replaced")
    steps = [*plan.build_steps, *plan.base.steps]
    if plan.changes:
        steps += [*refusing_steps(target), *plan.switch_steps]
    print_steps(steps, out)
    out(
        "then: the new kit verifies the ledger before anything of the installed kit is replaced;"
        " doctor (every check ok); only then the old environment and wheel are removed"
    )


AGAIN = "run the same command again: it repairs and finishes the update"


def _stale(target: Target, host: Host, plan: UpdatePlan, wheel: str) -> list[Step]:
    """Environments and wheels the launcher no longer needs."""
    found = host.run(
        list(
            target.root(
                "find", linux.KIT_DIR, linux.WHEEL_DIR, "-mindepth", "1", "-maxdepth", "1", "-print"
            )
        )
    )
    if found.returncode != 0:
        return []
    steps = []
    for path in found.stdout.decode("ascii", "replace").splitlines():
        folder, _, name = path.rpartition("/")
        if _VENV.fullmatch(path) is not None and path != plan.venv:
            steps.append(_remove_venv(target, path, f"remove the old environment {path}"))
        elif folder == linux.WHEEL_DIR and linux.WHEEL_NAME.fullmatch(name) and name != wheel:
            steps.append(
                Step(
                    f"remove the old wheel {path}",
                    target.root("rm", "-f", "--", path),
                    target.instance,
                )
            )
    return steps


def _switch(target: Target, host: Host, plan: UpdatePlan, out: Out, first: int) -> Outcome:
    """Build, check, make the launcher refuse, replace. The exit code of a refusal is 1 and
    leaves the installed kit as it was."""

    def put_back(why: str, launcher: bool) -> Outcome:
        steps = []
        if launcher:
            steps += swap(
                target, linux.LAUNCHER, plan.state.launcher, "0755", "put the old launcher back"
            )
        if plan.build:
            steps.append(_remove_venv(target, plan.venv, "remove the new environment"))
        done = run_steps(steps, host, out)
        if done.code != EXIT_OK:
            return Outcome(done.code, done.touched, f"{done.message}; {AGAIN}")
        kept = "the installed kit was not changed" if not plan.state.unfinished else AGAIN
        return Outcome(EXIT_REFUSED, [], f"refused: {why}; {kept}")

    if not plan.changes:
        return run_steps(plan.base.steps, host, out, first=first)
    done = run_steps(plan.build_steps, host, out, first=first)
    if done.code != EXIT_OK:
        return done
    first += len(plan.build_steps)
    try:
        check_ledger(target, host, plan.venv, plan.uid, plan.home)
    except InstallRefusedError as err:
        return put_back(str(err), False)
    out("checked: the new kit verifies the ledger; no run and no change is open")
    done = run_steps(plan.base.steps, host, out, first=first)
    if done.code != EXIT_OK:
        return done
    first += len(plan.base.steps)
    refusing = refusing_steps(target)
    done = run_steps(refusing, host, out, first=first)
    if done.code != EXIT_OK:
        return done
    first += len(refusing)
    try:
        # Nothing starts through the launcher now; what had started is looked for.
        check_idle(target, host, plan.uid, plan.home)
        check_ledger(target, host, plan.venv, plan.uid, plan.home)
    except InstallRefusedError as err:
        # An unfinished update's launcher already refused: it stays.
        return put_back(str(err), not plan.state.unfinished)
    return run_steps(plan.switch_steps, host, out, first=first)


def update(
    target: Target,
    host: Host,
    settings: linux_install.Settings,
    parts: Parts,
    out: Out,
    ask: Callable[[str], str],
    *,
    apply: bool,
    allow_older: bool,
) -> int:
    """`airlock update`. 0 done or nothing to do, 1 refused, 2 stopped part-way."""
    try:
        plan = make_plan(target, host, settings, parts, allow_older=allow_older)
    except InstallRefusedError as err:
        out(f"refused: {err}")
        return EXIT_REFUSED
    show(plan, target, out)
    if not apply:
        out("update: dry run; nothing is changed. Add --apply to make these changes.")
        if plan.build and settings.wheel_data is None:
            out(f"manual: pass --wheel with the pinned wheel {settings.wheel}")
        return EXIT_OK
    if plan.build and settings.wheel_data is None:
        out(f"refused: --apply needs --wheel with the pinned wheel {settings.wheel}")
        return EXIT_REFUSED
    expected = f"{linux.wheel_version(plan.state.wheel)} {linux.wheel_version(settings.wheel)}"
    try:
        typed = ask(f"Type the installed and the new version to apply ({expected}): ")
    except (EOFError, KeyboardInterrupt):
        typed = ""
    if typed.strip() != expected:
        out("refused: the confirmation did not match; nothing was changed")
        return EXIT_REFUSED
    done = _switch(target, host, plan, out, 1)
    if done.code != EXIT_OK:
        out(done.message)
        if done.code != EXIT_REFUSED:
            out(AGAIN)
        return done.code
    checks = parts.checks()
    for check in checks:
        out(f"{check.status:<8}{check.name}")
    if any(c.status != OK for c in checks):
        out(
            "refused: the new kit is in place, but doctor does not find every check ok; the old"
            f" environment is kept. Put right what `airlock doctor` names, then {AGAIN}"
        )
        return EXIT_REFUSED
    stale = _stale(target, host, plan, settings.wheel)
    try:
        # Looked for again: something may have started since the switch.
        check_idle(target, host, plan.uid, plan.home)
        check_unused(target, host, [s.argv[-1] for s in stale if _VENV.fullmatch(s.argv[-1])])
    except InstallRefusedError as err:
        out(
            f"update: the new kit is in place; the old environment is kept, since {err}. Run the"
            " same command again later to remove it"
        )
        return EXIT_OK
    cleanup = run_steps(stale, host, out)
    if cleanup.code != EXIT_OK:
        out(cleanup.message)
        out(AGAIN)
        return EXIT_USAGE
    out("update: done; run `airlock selftest` next")
    return EXIT_OK
