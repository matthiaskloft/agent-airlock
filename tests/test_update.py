"""`airlock update` on a simulated host: each refusal, each place a stop can fall, and that what
the kit has recorded is never touched."""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest
from fakehost import FakeHost, fail, ok
from linuxworld import LinuxWorld, LocalLinux
from test_windows_install import AGENT_D, AGENT_U, HOST, RUNNER_D, RUNNER_U, World

from agent_airlock import vault, zone
from agent_airlock.hosts import agent_room, linux, windows
from agent_airlock.hosts import linux_install as li
from agent_airlock.hosts import linux_update as lu
from agent_airlock.hosts import windows_install as wi
from agent_airlock.hosts import windows_update as wu
from agent_airlock.hosts.windows import OK, CommandResult

USER = "bob"
UID = 1000
OLD_WHEEL = "agent_airlock-0.0.0-py3-none-any.whl"
NEW_WHEEL = "agent_airlock-0.1.0-py3-none-any.whl"
OLD_DATA, NEW_DATA = b"old invented wheel", b"new invented wheel"
OLD_SHA = hashlib.sha256(OLD_DATA).hexdigest()
NEW_SHA = hashlib.sha256(NEW_DATA).hexdigest()
OWNER = b"# invented owner settings\n"
OLD_PINS = b"# old pins\n"
NEW_PINS = b"# new pins\n"
OLD = li.Settings(64 * 1024 * 1024, 1000, OLD_WHEEL, OLD_SHA, OLD_DATA, OWNER, OLD_PINS)
NEW = replace(OLD, wheel=NEW_WHEEL, wheel_sha256=NEW_SHA, wheel_data=NEW_DATA, pins_text=NEW_PINS)
NEW_VENV = linux.venv_path(NEW_SHA)
TARGET = linux.local_target(USER, is_root=False)
LOCK = f"/run/user/{UID}/agent-airlock-run.lock"

RECORDED = {
    zone.LEDGER_PATH: b"a ledger\n",
    zone.LEDGER_PATH + ".lock": b"",
    zone.SHAPES_DIR + "/a.shape": b"a shape\n",
    zone.PROJECTS_DIR + "/a.toml": b"a project\n",
    zone.APPROVED_DIR + "/a.json": b"an approval\n",
    "/var/lib/airlock-images/store": b"an image\n",
}


@dataclass
class UpdateWorld(LinuxWorld):
    """A LinuxWorld that also knows the commands of an update."""

    containers: bytes = b""
    lock_code: int = 0  # flock --nonblock: 0 free, 1 held
    open_run: bool = False
    open_change: bool = False
    unverifiable: set[str] = field(default_factory=set)  # environments that cannot verify
    running_from: set[str] = field(default_factory=set)  # environments a process runs from

    def command(self, user: str, cmd: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if cmd[:4] == ("env", "-i", "-C", "/"):
            rest = tuple(a for a in cmd[4:] if re.match("[A-Z_]+=", a) is None)
            if rest[:2] == ("podman", "ps"):
                return ok(self.containers)
            if rest[0].startswith(linux.KIT_DIR) and lu.CHECK_SCRIPT in rest:
                venv = rest[0].removesuffix("/bin/python")
                if venv in self.unverifiable:
                    return fail(1, b"unreadable line 1\n")
                if f"{venv}/bin/airlock" not in self.files:
                    return fail(127)
                run = "open" if self.open_run else "none"
                change = "open" if self.open_change else "none"
                return ok(f"run {run}\nsettings {change}\n".encode())
        name = cmd[0]
        if name == "pgrep":
            assert cmd[1:3] == ("--full", "--")
            return ok() if cmd[3][1:].removesuffix("/bin/") in self.running_from else fail(1)
        if name == "flock":
            return fail(self.lock_code) if self.lock_code else ok()
        if name == "sync":
            return ok()
        if cmd[:3] == ("rm", "-f", "--"):
            gone = cmd[3]
            for path in [p for p in self.files if p == gone or p.startswith(gone + "/")]:
                del self.files[path]
            self.dirs = {d for d in self.dirs if d != gone and not d.startswith(gone + "/")}
            return ok()
        if cmd[:3] == ("install", "-m", "0600"):
            assert cmd[7] == "/dev/null"
            self.files[cmd[8]] = b""
            self.meta[cmd[8]] = ("root", 0o600)
            return ok()
        if name == "dd" and "conv=fsync" in cmd:
            path = cmd[1].removeprefix("of=")
            assert stdin is not None and self.meta[path] == ("root", 0o600)
            self.files[path] = stdin
            return ok()
        if cmd[:3] == ("mv", "-T", "-f"):
            source, dest = cmd[3], cmd[4]
            if source not in self.files:
                return fail(1)
            self.files[dest] = self.files.pop(source)
            if source in self.meta:
                self.meta[dest] = self.meta.pop(source)
            else:
                self.meta.pop(dest, None)
            return ok()
        if name.endswith("/bin/python") and cmd[1:4] == ("-I", "-m", "pip"):
            venv = name.removesuffix("/bin/python")
            if venv not in self.dirs or cmd[-1] not in self.files:
                return fail(1)
            self._installed(venv)
            return ok()
        if name == "find" and cmd[1:3] == (linux.KIT_DIR, linux.WHEEL_DIR):
            every = self.dirs | set(self.files)
            found = sorted(p for p in every if p.rpartition("/")[0] in (cmd[1], cmd[2]))
            return ok("".join(p + "\n" for p in found).encode())
        if name == "find" and "-lname" in cmd:
            paths = cmd[1 : cmd.index("(")]
            assert cmd == linux.find_loose(paths)
            out_of_the_kit = {
                p
                for p, to in self.links.items()
                if ".." in to or (to.startswith("/") and not to.startswith("/usr/"))
            }
            not_roots = {p for p, (owner, _) in self.meta.items() if owner != "root"}
            found = self.loose | out_of_the_kit | not_roots
            under = sorted(p for p in found if p.startswith(paths))
            return ok("".join(f"{p}\n" for p in under[:1]).encode())
        return super().command(user, cmd, stdin)


class Stop:
    """Raises KeyboardInterrupt before the `at`-th command of a run, as Ctrl-C or a power cut."""

    def __init__(self, inner, at: int | None) -> None:
        self.inner, self.at, self.count = inner, at, 0

    def __call__(self, argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        self.count += 1
        if self.count == self.at:
            raise KeyboardInterrupt
        return self.inner(argv, stdin)


def installed() -> UpdateWorld:
    """A runner host provisioned with the old kit, that has recorded things."""
    world = UpdateWorld()
    lines: list[str] = []
    code = li.provision(TARGET, make(world), OLD, lines.append, lambda _: USER, apply=True)
    assert code == 0, lines
    world.files.update(RECORDED)
    # The administrator has put the new pin into the pins file (its place on a Linux host).
    world.files[linux.PINS_PATH] = NEW_PINS
    return world


def make(world: LinuxWorld) -> FakeHost:
    return FakeHost(responders=[LocalLinux(world).responder])


def update(
    host: FakeHost,
    settings: li.Settings = NEW,
    *,
    apply: bool = True,
    typed: str | None = "0.0.0 0.1.0",
    allow_older: bool = False,
) -> tuple[int, list[str]]:
    lines: list[str] = []

    def ask(_: str) -> str:
        if typed is None:
            raise EOFError
        return typed

    parts = lu.LocalParts(TARGET, host, settings.expected())
    code = lu.update(
        TARGET, host, settings, parts, lines.append, ask, apply=apply, allow_older=allow_older
    )
    return code, lines


def doctor_ok(world: UpdateWorld, settings: li.Settings) -> bool:
    host = make(world)
    found = linux.doctor(TARGET, lambda argv: host.run(list(argv)), settings.expected())
    return all(c.status == OK for c in found)


def kit_of(world: UpdateWorld) -> dict[str, bytes]:
    return {
        p: d
        for p, d in world.files.items()
        if p.startswith((linux.KIT_DIR, linux.CONFIG_DIR)) or p == linux.LAUNCHER
    }


def recorded(world: UpdateWorld) -> dict[str, bytes]:
    return {p: world.files.get(p, b"<gone>") for p in RECORDED}


# --- the plain way ---------------------------------------------------------------------------


def test_update_replaces_the_kit_and_keeps_what_was_recorded() -> None:
    world = installed()
    assert doctor_ok(world, OLD)
    host = make(world)
    code, lines = update(host)
    assert code == 0, lines
    assert doctor_ok(world, NEW)
    assert recorded(world) == RECORDED
    assert world.files[linux.LAUNCHER] == linux.launcher(NEW_VENV)
    assert world.files[linux.KIT_PIN_PATH] == linux.kit_pin(NEW_WHEEL, NEW_SHA)
    # The old environment and wheel are gone only now, after the checks.
    assert linux.VENV not in world.dirs
    assert f"{linux.WHEEL_DIR}/{OLD_WHEEL}" not in world.files
    assert f"version 0.0.0, {OLD_WHEEL}" in "\n".join(lines)


def test_an_update_leaves_nothing_writable_by_others_whatever_the_umask() -> None:
    world = installed()
    world.loose_umask, world.ever_writable = True, set()
    code, lines = update(make(world))
    assert code == 0, lines
    assert world.ever_writable == set() and world.loose == set()
    assert world.pip_folder == ("root", 0o700)  # closed to others while root fills it
    assert world.meta[NEW_VENV] == ("root", 0o755)


def test_a_new_file_others_can_write_stops_the_update_before_the_switch() -> None:
    world = installed()
    world.pip_leaves_loose = True

    def untightened(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if argv[-4:-1] == ("chmod", "-R", "go-w"):
            return ok()  # as if the file could not be tightened
        return LocalLinux(world).responder(argv, stdin)

    before = kit_of(world)
    host = FakeHost(responders=[untightened])
    code, lines = update(host)
    assert code != 0 and any("no file of the kit can be written" in line for line in lines)
    assert not any("mv" in argv for argv, _ in host.calls)
    assert all(kit_of(world)[path] == data for path, data in before.items())


def test_nothing_recorded_is_named_by_a_command_that_changes() -> None:
    world = installed()
    host = make(world)
    assert update(host)[0] == 0
    changing = ("dd", "mv", "rm", "chmod", "chown", "install", "useradd", "apt-get")
    for argv, _ in host.calls:
        words = argv[2:]  # behind sudo -n
        if words and words[0] in changing:
            assert not any(a.startswith((zone.LEDGER_DIR + "/", linux.OUTPUT_AREA)) for a in words)


def test_dry_run_changes_nothing() -> None:
    world = installed()
    before = dict(world.files), set(world.dirs)
    host = make(world)
    code, lines = update(host, apply=False)
    assert code == 0, lines
    assert (dict(world.files), set(world.dirs)) == before
    assert any(a.startswith("update: dry run") for a in lines)
    assert any(f"version 0.1.0, {NEW_WHEEL}" in a for a in lines)


@pytest.mark.parametrize("typed", ["0.1.0 0.0.0", "yes", "", None])
def test_apply_needs_the_two_versions_typed(typed: str | None) -> None:
    world = installed()
    before = kit_of(world)
    code, lines = update(make(world), typed=typed)
    assert code == 1 and "confirmation" in lines[-1]
    assert kit_of(world) == before


def test_apply_needs_the_wheel() -> None:
    world = installed()
    code, lines = update(make(world), replace(NEW, wheel_data=None))
    assert code == 1 and "--wheel" in lines[-1]


def test_an_updated_host_needs_no_second_change_and_install_keeps_it() -> None:
    world = installed()
    assert update(make(world))[0] == 0
    before = kit_of(world)
    host = make(world)
    code, lines = update(host, typed="0.1.0 0.1.0")
    assert code == 0, lines
    assert kit_of(world) == before
    assert not any("mv" in argv for argv, _ in host.calls)
    # provision, run again after an update, keeps the environment the launcher runs.
    said: list[str] = []
    code = li.provision(TARGET, make(world), NEW, said.append, lambda _: USER, apply=True)
    assert code == 0, said
    assert kit_of(world) == before


def test_a_changed_pins_copy_alone_is_replaced_without_building() -> None:
    world = installed()
    assert update(make(world))[0] == 0
    world.files[linux.PINS_PATH] = b"# older copy\n"
    host = make(world)
    code, lines = update(host, typed="0.1.0 0.1.0")
    assert code == 0, lines
    assert world.files[linux.PINS_PATH] == NEW_PINS
    assert not any("venv" in argv for argv, _ in host.calls)


# --- refusals: nothing of the installed kit changes ------------------------------------------


def refused(world: UpdateWorld, words: str, **kwargs) -> list[str]:
    before = kit_of(world)
    code, lines = update(make(world), **kwargs)
    assert code == 1, lines
    assert words in lines[-1], lines
    assert kit_of(world) == before
    assert recorded(world) == RECORDED
    return lines


def test_a_wheel_that_is_not_the_pinned_one_is_refused() -> None:
    refused(installed(), "not the pinned", settings=replace(NEW, wheel_data=b"other"))


def test_a_host_without_a_kit_is_refused() -> None:
    world = installed()
    del world.files[linux.KIT_PIN_PATH]
    refused(world, "no installed kit")


def test_a_kit_that_others_can_write_is_refused() -> None:
    world = installed()
    world.loose.add(f"{linux.VENV}/bin/airlock")
    refused(world, "not root's alone")


def test_owner_settings_that_differ_on_the_runner_host_are_refused() -> None:
    world = installed()
    world.files[linux.OWNER_PATH] = b"# others\n"
    refused(world, "airlock settings")


def test_missing_owner_settings_are_written() -> None:
    world = installed()
    del world.files[linux.OWNER_PATH]
    assert update(make(world))[0] == 0
    assert world.files[linux.OWNER_PATH] == OWNER


def _older() -> tuple[UpdateWorld, li.Settings]:
    world = installed()
    assert update(make(world))[0] == 0
    world.files[linux.PINS_PATH] = OLD_PINS
    return world, OLD


def test_an_older_version_is_refused_unless_said() -> None:
    world, older = _older()
    refused(world, "--allow-older", settings=older, typed="0.1.0 0.0.0")
    code, lines = update(make(world), older, typed="0.1.0 0.0.0", allow_older=True)
    assert code == 0, lines
    assert doctor_ok(world, OLD)
    assert recorded(world) == RECORDED


@pytest.mark.parametrize(
    ("old", "new", "older"),
    [
        ("0.1.0", "0.2.0", False),
        ("0.1", "0.1.0", False),
        ("0.9.0", "0.10.0", False),
        ("0.10.0", "0.9.0", True),
        ("0.1.0", "0.1.0rc1", True),
        ("0.1.0+a", "0.2.0", True),
    ],
)
def test_versions_that_go_back_or_cannot_be_compared(old: str, new: str, older: bool) -> None:
    if older:
        with pytest.raises(li.InstallRefusedError):
            lu.version_note(old, new, allow_older=False)
        assert lu.version_note(old, new, allow_older=True) is not None
    else:
        lu.version_note(old, new, allow_older=False)


@pytest.mark.parametrize(
    ("change", "words"),
    [
        ({"lock_code": 1}, "in progress"),
        ({"lock_code": 3}, "run lock cannot"),
        ({"containers": b"0123456789ab\n"}, "in progress"),
        ({"open_run": True}, "a run is open"),
        ({"open_change": True}, "change of the owner settings is open"),
        ({"unverifiable": {linux.VENV}}, "cannot verify the ledger"),
    ],
)
def test_a_busy_or_unreadable_host_is_refused(change: dict, words: str) -> None:
    world = installed()
    world.files[LOCK] = b""
    for name, value in change.items():
        setattr(world, name, value)
    refused(world, words)


def test_a_new_kit_that_cannot_verify_the_ledger_changes_nothing() -> None:
    world = installed()
    world.unverifiable = {NEW_VENV}
    host = make(world)
    code, lines = update(host)
    assert code == 1 and "cannot verify the ledger" in lines[-1], lines
    # Refused before anything of the installed kit is replaced, the launcher too.
    assert not any("mv" in argv for argv, _ in host.calls)
    assert NEW_VENV not in world.dirs and doctor_ok(world, OLD)


def test_a_run_that_starts_during_the_build_puts_the_old_launcher_back() -> None:
    world = installed()

    def starts(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if argv[-4:] == ("chmod", "-R", "go-w", NEW_VENV):
            world.containers = b"0123456789ab\n"
        return LocalLinux(world).responder(argv, stdin)

    before = kit_of(world)
    host = FakeHost(responders=[starts])
    code, lines = update(host)
    assert code == 1 and "in progress" in lines[-1], lines
    assert kit_of(world) == before and doctor_ok(world, OLD)


def test_a_damaged_live_environment_of_the_pinned_kit_is_not_rebuilt_in_place() -> None:
    world = installed()
    assert update(make(world))[0] == 0
    del world.files[f"{NEW_VENV}/bin/airlock"]
    refused(world, "damaged", typed="0.1.0 0.1.0")


def test_a_failing_doctor_keeps_the_old_environment_and_a_rerun_removes_it() -> None:
    world = installed()
    world.files[linux.DELEGATE_PATH] = linux.delegate_conf()
    real = world.handle

    def broken(user, cmd, stdin):
        if cmd[:2] == ("stat", "--file-system"):
            return fail(1)  # the output area is not mounted
        return real(user, cmd, stdin)

    world.handle = broken  # type: ignore[method-assign]
    code, lines = update(make(world))
    assert code == 1 and "old environment is kept" in lines[-1], lines
    assert linux.VENV in world.dirs
    world.handle = real  # type: ignore[method-assign]
    code, lines = update(make(world), typed="0.1.0 0.1.0")
    assert code == 0, lines
    assert linux.VENV not in world.dirs


# --- a stop at every place --------------------------------------------------------------------


_AGAIN_DATA = b"another invented wheel"
AGAIN_BUILD = replace(
    NEW,
    wheel=OLD_WHEEL,
    wheel_sha256=hashlib.sha256(_AGAIN_DATA).hexdigest(),
    wheel_data=_AGAIN_DATA,
)


@pytest.mark.parametrize("new", [NEW, AGAIN_BUILD], ids=["next version", "same version"])
def test_a_stop_at_every_command_leaves_a_whole_kit_or_one_doctor_reports(
    new: li.Settings,
) -> None:
    version = linux.wheel_version(new.wheel)
    venv = linux.venv_path(new.wheel_sha256)
    clean = installed()
    counted = Stop(LocalLinux(clean).responder, None)
    typed = f"0.0.0 {version}"
    assert update(FakeHost(responders=[counted]), new, typed=typed)[0] == 0
    want = kit_of(clean)
    states = {"old": 0, "broken": 0, "new": 0}
    for at in range(1, counted.count + 1):
        world = installed()
        old = kit_of(world)
        stop = Stop(LocalLinux(world).responder, at)
        with pytest.raises(KeyboardInterrupt):
            update(FakeHost(responders=[stop]), new, typed=f"0.0.0 {version}")
        world.files.pop(linux.LAUNCHER + ".new", None)
        now = kit_of(world)
        is_old = all(now.get(p) == d for p, d in old.items()) and doctor_ok(world, OLD)
        is_new = world.files[linux.LAUNCHER] == linux.launcher(venv) and doctor_ok(world, new)
        if is_old:
            states["old"] += 1
        elif is_new:
            states["new"] += 1
        else:
            states["broken"] += 1
            # Broken for both kits, and nothing can be run through the launcher.
            assert not doctor_ok(world, OLD) and not doctor_ok(world, new), at
            assert world.files[linux.LAUNCHER] == lu.REFUSING, at
        assert recorded(world) == RECORDED, at
        # The same command again finishes, whatever it was stopped at.
        typed = f"{linux.wheel_version(linux.installed_kit(world.files[linux.KIT_PIN_PATH])[0])}"
        code, lines = update(make(world), new, typed=f"{typed} {version}")
        assert code == 0, (at, lines)
        assert doctor_ok(world, new), at
        assert kit_of(world) == want, at
        assert recorded(world) == RECORDED, at
    assert all(states.values()), states


def test_the_refusing_launcher_is_in_place_for_every_change_of_a_live_file() -> None:
    world = installed()
    seen: list[str] = []

    def watch(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        words = argv[2:]
        if words[:3] == ("mv", "-T", "-f") and words[4] != linux.LAUNCHER:
            assert world.files[linux.LAUNCHER] == lu.REFUSING, words
            seen.append(words[4])
        return LocalLinux(world).responder(argv, stdin)

    host = FakeHost(responders=[watch])
    assert update(host)[0] == 0
    assert linux.KIT_PIN_PATH in seen
    calls = [argv[2:] for argv, _ in host.calls]
    last = max(i for i, c in enumerate(calls) if c[:3] == ("mv", "-T", "-f"))
    # Everything is on disk before the new launcher is put in place, and after it.
    assert ("sync",) in calls[last - 6 : last] and calls[last + 1] == ("sync",)


# --- the Windows host -------------------------------------------------------------------------


def windows_host(world: World | None = None) -> tuple[World, UpdateWorld]:
    world = world or World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    plain = world.made_by_kit(RUNNER_D, RUNNER_U, wi.RUNNER)
    runner = UpdateWorld(systemd=True)
    runner.users = plain.users
    runner.files.update(plain.files)
    runner.dirs |= plain.dirs
    world.instances[RUNNER_D] = runner
    target = wi.runner_target(HOST)
    host = windows_fake(world)
    done = li.apply_both(target, host, OLD, lambda _: None)
    assert done.code == 0, done.message
    runner.files.update(RECORDED)
    return world, runner


def windows_fake(world: World) -> FakeHost:
    return FakeHost(responders=[world.responder])


def windows_update(world: World, **kwargs) -> tuple[int, list[str], FakeHost]:
    lines: list[str] = []
    host = windows_fake(world)
    code = wu.update(
        HOST,
        host,
        NEW,
        lines.append,
        lambda _: "0.0.0 0.1.0",
        apply=kwargs.get("apply", True),
        allow_older=False,
    )
    return code, lines, host


def terminated(host: FakeHost) -> list[str]:
    return [argv[2] for argv, _ in host.calls if argv[:2] == ("wsl.exe", "--terminate")]


def test_windows_update_replaces_the_pins_copy_and_leaves_the_agent_instance_alone() -> None:
    world, runner = windows_host()
    code, lines, host = windows_update(world)
    assert code == 0, lines
    assert runner.files[linux.PINS_PATH] == NEW_PINS
    assert runner.files[linux.LAUNCHER] == linux.launcher(NEW_VENV)
    assert {p: runner.files.get(p) for p in RECORDED} == RECORDED
    assert terminated(host) == []
    assert not any(argv[2:3] == (AGENT_D,) and "mv" in argv for argv, _ in host.calls)


def test_an_update_starts_the_vaults_unit_also_where_its_file_is_in_place() -> None:
    world, runner = windows_host()
    assert vault.UNIT_PATH in runner.files  # as an update leaves it that stopped before starting
    code, lines, host = windows_update(world)
    assert code == 0, lines
    started = [a for a, _ in host.calls if a[-3:] == ("enable", "--now", vault.UNIT)]
    assert started and all(a[2] == RUNNER_D for a in started)


def test_windows_update_replaces_an_older_boot_script_and_restarts_the_agent() -> None:
    world, _ = windows_host()
    agent = world.instances[AGENT_D]
    agent.files[agent_room.BOOT_PATH] = b"#!/bin/sh\n# an older one\n"
    agent.__class__ = UpdateWorld
    for name, value in UpdateWorld().__dict__.items():
        agent.__dict__.setdefault(name, value)
    code, lines, host = windows_update(world)
    assert code == 0, lines
    assert agent.files[agent_room.BOOT_PATH] == agent_room.BOOT_SCRIPT
    assert terminated(host) == [AGENT_D]


def test_windows_update_after_a_stop_restarts_the_agent_again() -> None:
    world, runner = windows_host()
    runner.files[linux.LAUNCHER] = lu.REFUSING
    code, lines, host = windows_update(world)
    assert code == 0, lines
    assert terminated(host) == [AGENT_D]


@pytest.mark.parametrize(
    ("spoil", "words"),
    [
        (lambda w: w.listed.remove(AGENT_D), "does not exist"),
        (lambda w: w.instances[RUNNER_D].files.pop(wi.MARKER_PATH), "no marker"),
        (
            lambda w: w.instances[AGENT_D].files.update({"/etc/wsl.conf": b"[automount]\n"}),
            "not intact",
        ),
    ],
)
def test_windows_update_refuses_instances_it_did_not_make_or_that_are_not_intact(
    spoil, words: str
) -> None:
    world, runner = windows_host()
    spoil(world)
    before = kit_of(runner)
    code, lines, _ = windows_update(world)
    assert code == 1 and words in lines[-1], lines
    assert kit_of(runner) == before


# --- what changes, and in which order --------------------------------------------------------


def test_the_new_kit_verifies_the_ledger_before_the_host_is_touched() -> None:
    world = installed()
    world.absent = {"git"}  # a package the host is missing
    world.unverifiable = {NEW_VENV}
    host = make(world)
    code, lines = update(host)
    assert code == 1 and "cannot verify the ledger" in lines[-1], lines
    assert not any("apt-get" in argv for argv, _ in host.calls)


def test_a_run_opened_while_the_launcher_refuses_puts_the_old_launcher_back() -> None:
    world = installed()

    def opens(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if argv[-2:] == (linux.LAUNCHER + ".new", linux.LAUNCHER):
            world.open_run = True
        return LocalLinux(world).responder(argv, stdin)

    before = kit_of(world)
    code, lines = update(FakeHost(responders=[opens]))
    assert code == 1 and "a run is open" in lines[-1], lines
    assert kit_of(world) == before and doctor_ok(world, OLD)


@pytest.mark.parametrize(
    "meta", [("root", 0o775), ("root", 0o700), (USER, 0o755)], ids=["group", "closed", "owner"]
)
def test_a_kit_folder_that_is_not_roots_0755_is_refused(meta: tuple[str, int]) -> None:
    world = installed()
    world.meta[linux.KIT_DIR] = meta
    # 0700 lets no one else write: only the check of the exact mode refuses it.
    refused(world, "not root's alone" if meta == ("root", 0o700) else "only root can write")


def test_a_kit_file_of_another_owner_is_refused() -> None:
    world = installed()
    world.meta[f"{linux.WHEEL_DIR}/{OLD_WHEEL}"] = (USER, 0o644)
    refused(world, "not root's alone")


@pytest.mark.parametrize("target", ["/var/lib/airlock/code.py", "/usr/../var/x", "../../x"])
def test_a_link_that_leads_out_of_the_kit_is_refused(target: str) -> None:
    world = installed()
    world.links[f"{linux.VENV}/lib/x.py"] = target
    refused(world, "not root's alone")


def test_doctor_does_not_take_a_launcher_for_another_wheels_environment() -> None:
    world = installed()
    assert update(make(world))[0] == 0
    other = linux.venv_path("ab" * 32)
    world.files[f"{other}/bin/airlock"] = b""
    world.files[linux.LAUNCHER] = linux.launcher(other)
    assert not doctor_ok(world, NEW)


def test_a_launcher_and_an_environment_that_do_not_fit_are_repaired() -> None:
    world = installed()
    assert update(make(world))[0] == 0
    want = kit_of(world)
    world.files[linux.LAUNCHER] = linux.launcher(linux.venv_path("ab" * 32))  # not there
    code, lines = update(make(world), typed="0.1.0 0.1.0")
    assert code == 0, lines
    assert kit_of(world) == want and doctor_ok(world, NEW)


@pytest.mark.parametrize("folder", [zone.CODE_DIR, zone.DATA_DIR])  # newer than some kits
def test_missing_folders_of_the_runner_user_are_made_by_that_user(folder: str) -> None:
    world = installed()
    world.dirs.discard(folder)
    host = make(world)
    assert update(host)[0] == 0
    assert folder in world.dirs and world.meta[folder] == (USER, 0o700)
    for argv, _ in host.calls:  # the folders inside the ledger folder are made by their owner
        if argv[2:4] != ("-H", "-u"):
            changing = {"install", "mkdir", "chown", "chmod"} & set(argv)
            assert not (changing and any(a.startswith(zone.LEDGER_DIR + "/") for a in argv)), argv


@pytest.mark.parametrize("path", [linux.OUTPUT_UNIT_PATH, linux.DELEGATE_PATH])
def test_a_unit_file_of_another_kit_is_replaced(path: str) -> None:
    world = installed()
    want = world.files[path]
    world.files[path] = b"# as an earlier kit wrote it\n"
    host = make(world)
    assert update(host)[0] == 0
    assert world.files[path] == want
    assert any("daemon-reload" in argv for argv, _ in host.calls)


# --- runs, leftovers and versions ------------------------------------------------------------


@pytest.mark.parametrize("what", ["container", "process"])
def test_the_old_environment_stays_while_something_still_runs(what: str) -> None:
    world = installed()

    def starts(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if argv[-1] == "sync":  # after the last check before the switch
            if what == "container":
                world.containers = b"0123456789ab\n"
            else:
                world.running_from = {linux.VENV}
        return LocalLinux(world).responder(argv, stdin)

    code, lines = update(FakeHost(responders=[starts]))
    assert code == 0 and "old environment is kept" in lines[-1], lines
    assert linux.VENV in world.dirs and world.files[linux.LAUNCHER] == linux.launcher(NEW_VENV)
    world.containers, world.running_from = b"", set()
    code, lines = update(make(world), typed="0.1.0 0.1.0")
    assert code == 0 and linux.VENV not in world.dirs, lines


def test_what_the_kit_did_not_put_under_its_folder_stays() -> None:
    world = installed()
    left = {f"{linux.KIT_DIR}/notes", f"{linux.KIT_DIR}/venv.bak", f"{linux.WHEEL_DIR}/other.whl"}
    for path in left:
        world.files[path] = b"someone's"
    assert update(make(world))[0] == 0
    assert left <= set(world.files)


def test_the_same_version_with_other_content_is_said_and_replaced() -> None:
    world = installed()
    data = b"another invented wheel"
    again = replace(
        NEW, wheel=OLD_WHEEL, wheel_sha256=hashlib.sha256(data).hexdigest(), wheel_data=data
    )
    code, lines = update(make(world), again, typed="0.0.0 0.0.0")
    assert code == 0, lines
    assert any("which of two builds is older cannot be told" in line for line in lines)
    assert doctor_ok(world, again)


@pytest.mark.parametrize("version", ["1.0rc1", "1..0", "0.1.0+local", "1.0.0.0.0.0.0", "1.a"])
def test_a_version_that_cannot_be_compared_needs_allow_older(version: str) -> None:
    assert lu.release(version) is None
    with pytest.raises(lu.InstallRefusedError, match="cannot be compared"):
        lu.version_note("0.1.0", version, allow_older=False)
    assert "--allow-older" in str(lu.version_note("0.1.0", version, allow_older=True))


# --- one version of the checkout and the wheel ------------------------------------------------


def _wheel(files: dict[str, bytes]) -> bytes:
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w") as wheel:
        for name, data in files.items():
            wheel.writestr(name, data)
    return held.getvalue()


def test_the_checkout_and_the_pinned_wheel_must_be_the_same(tmp_path: Path) -> None:
    package = tmp_path / "agent_airlock"
    (package / "hosts").mkdir(parents=True)
    (package / "__init__.py").write_bytes(b"one\r\ntwo\r\n")
    (package / "hosts" / "linux.py").write_bytes(b"three\n")
    same = {"agent_airlock/__init__.py": b"one\ntwo\n", "agent_airlock/hosts/linux.py": b"three\n"}

    def problem(files: dict[str, bytes] | None, version: str = "0.1.0") -> str | None:
        data = None if files is None else _wheel(files)
        return lu.checkout_problem(NEW_WHEEL, data, version, package)

    assert problem(same) is None and problem(None) is None
    assert "this checkout is 0.2.0" in str(problem(same, "0.2.0"))
    assert "this checkout is 0.2.0" in str(problem(None, "0.2.0"))
    for other in (
        {**same, "agent_airlock/hosts/linux.py": b"four\n"},
        {**same, "agent_airlock/new.py": b""},
        {"agent_airlock/__init__.py": b"one\ntwo\n"},
    ):
        assert "not built from this checkout" in str(problem(other))
    assert "cannot be read" in str(lu.checkout_problem(NEW_WHEEL, b"x", "0.1.0", package))


def test_a_link_in_place_of_a_folder_of_the_runner_user_stops_the_update() -> None:
    world = installed()
    world.dirs.discard(zone.CODE_DIR)
    world.links[zone.CODE_DIR] = "/etc"
    refused(world, "a link is not one")


def test_a_link_that_appears_after_the_plan_leaves_the_old_kit_whole() -> None:
    world = installed()
    world.dirs.discard(zone.CODE_DIR)

    def appears(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if "venv" in argv:  # the plan is made; the new environment is being built
            world.links[zone.CODE_DIR] = "/etc"
        return LocalLinux(world).responder(argv, stdin)

    before = kit_of(world)
    code, lines = update(FakeHost(responders=[appears]))
    assert code == 1 and f"check {zone.CODE_DIR}" in lines[-1], lines
    assert all(kit_of(world)[path] == data for path, data in before.items())
    assert world.files[linux.LAUNCHER] != lu.REFUSING


# --- folders root writes into, leftovers, a closed umask --------------------------------------


def test_every_folder_above_what_an_update_writes_is_checked() -> None:
    runner = {"/", "/etc", "/opt", "/usr", "/usr/local", "/usr/local/bin"}
    assert runner | {"/home", "/srv", "/srv/airlock", "/var", "/var/lib"} <= set(linux.ROOT_FOLDERS)
    agent = {"/", "/etc", "/usr", "/usr/local", "/usr/local/sbin"}
    assert agent | {"/srv", "/var", "/var/lib", "/var/lib/airlock-agent"} <= set(
        windows.AGENT_FOLDERS
    )
    # What another account owns is not asked to be root's.
    assert linux.LEDGER_DIR not in linux.ROOT_FOLDERS
    assert linux.OUTPUT_AREA not in linux.ROOT_FOLDERS
    assert agent_room.DATA_PATH not in windows.AGENT_FOLDERS


@pytest.mark.parametrize("folder", linux.ROOT_FOLDERS)
@pytest.mark.parametrize("meta", [("root", 0o775), (USER, 0o755)], ids=["mode", "owner"])
def test_a_folder_root_writes_into_that_others_control_is_refused(
    folder: str, meta: tuple[str, int]
) -> None:
    world = installed()
    world.dirs.add(folder)
    world.meta[folder] = meta
    before = kit_of(world)
    host = make(world)
    code, lines = update(host)
    assert code != 0 and folder in lines[-1] and "only root can write" in lines[-1], lines
    assert host.changing_calls() == [] and kit_of(world) == before


@pytest.mark.parametrize("folder", windows.AGENT_FOLDERS)
def test_windows_update_refuses_a_folder_of_the_agent_instance_that_others_control(
    folder: str,
) -> None:
    world, _ = windows_host()
    agent = world.instances[AGENT_D]
    agent.dirs.add(folder)
    agent.meta[folder] = ("root", 0o777)
    code, lines, host = windows_update(world)
    assert code != 0 and f"{folder} in {AGENT_D}" in lines[-1], lines
    assert host.changing_calls() == []


def test_a_link_where_the_new_environment_goes_stops_the_update() -> None:
    world = installed()
    venv = linux.venv_path(NEW.wheel_sha256)
    world.links[venv] = "/usr/lib/x"  # find_loose lets a link into /usr pass
    host = make(world)
    code, lines = update(host)
    assert code != 0 and "not a folder of root's" in lines[-1], lines
    assert host.changing_calls() == [] and world.links[venv] == "/usr/lib/x"


def test_a_closed_umask_of_roots_leaves_what_the_runner_user_needs() -> None:
    """Root's umask 0077: the staged wheel and the new environment are still readable."""
    world = installed()
    world.closed_umask = True
    venv = linux.venv_path(NEW.wheel_sha256)
    seen: dict[str, int] = {}
    fake = LocalLinux(world).responder

    def watch(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if lu.CHECK_SCRIPT in argv and any(a.startswith(venv) for a in argv):
            for path in (venv, f"{venv}/bin/airlock", f"{venv}/{NEW.wheel}"):
                seen[path] = world.meta[path][1]
        return fake(argv, stdin)

    code, lines = update(FakeHost(responders=[watch]))
    assert code == 0, lines
    assert seen[venv] == 0o755 and seen[f"{venv}/{NEW.wheel}"] == 0o644
    assert seen[f"{venv}/bin/airlock"] & 0o004
    assert world.meta[f"{linux.WHEEL_DIR}/{NEW.wheel}"] == ("root", 0o644)
    assert doctor_ok(world, NEW)
