"""`install` for Windows against a fake host: both halves, every refusal, the dry run."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from types import SimpleNamespace

import pytest
from fakehost import FakeHost, fail, ok, u16
from linuxworld import LinuxWorld
from wslprobe import (
    ENVIRON,
    FOLDER,
    PROBE_DATA,
    PROBE_PATH,
    PROBE_SHA,
    PROBE_SRC,
    REFUSAL,
    SIGNATURE_ARGV,
    SIGNED,
    ProbeInstance,
    Room,
    launch_argv,
    windows_side,
)

from agent_airlock import vault, zone
from agent_airlock.config import WindowsHost
from agent_airlock.hosts import agent_room, linux, windows
from agent_airlock.hosts import linux_install as li
from agent_airlock.hosts import windows_install as wi
from agent_airlock.hosts import windows_probe as wp
from agent_airlock.hosts import windows_selftest as ws
from agent_airlock.hosts import windows_update as wu
from agent_airlock.hosts.plan import CLOSED, under_umask, write_new
from agent_airlock.hosts.windows import (
    ALL_CHECK_NAMES,
    SUDO_PROBE,
    CommandResult,
    doctor,
)
from agent_airlock.pins import ImagePin

ENV = "/usr/bin/env"
FIXED = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

AGENT_D = "lab-agents"
RUNNER_D = "lab-runner"
AGENT_U = "alice"
RUNNER_U = "bob"
SHA = "ab" * 32
IMAGE = ImagePin(
    "invented-linux",
    "https://images.example.org/invented-linux.tar",
    SHA,
    "https://images.example.org/SHA256SUMS",
)
HOST = WindowsHost(AGENT_D, RUNNER_D, AGENT_U, RUNNER_U, IMAGE.name)
DIR = "C:\\Airlock\\instances"
IMAGE_FILE = "C:\\Downloads\\invented-linux.tar"
CONFIRM = f"{AGENT_D} {RUNNER_D}"
# The form observed from a real wsl.exe (localized label, no byte order mark).
VERSION_OUT = u16("WSL-Version: 2.6.3.0\r\nKernelversion: 6.6.87.2-1\r\n")
WHEEL = "agent_airlock-0.0.0-py3-none-any.whl"
WHEEL_DATA = b"invented wheel bytes"
PINS = b"[image.invented-linux]\n"
SETTINGS = li.Settings(
    64 * 1024 * 1024,
    1000,
    WHEEL,
    hashlib.sha256(WHEEL_DATA).hexdigest(),
    WHEEL_DATA,
    b'[project]\nname = "lab"\n',
    PINS,
)


@dataclass
class World:
    """A simulated Windows host: wsl.exe, and a simulated Linux in each instance."""

    listed: list[str] = field(default_factory=list)
    instances: dict[str, LinuxWorld] = field(default_factory=dict)
    version: CommandResult = field(default_factory=lambda: ok(VERSION_OUT))
    fail_on: str | None = None  # a word: the first command holding it fails
    sudo_present: bool = False  # a minimal image has no sudo
    setid_left: bool = False  # the image has set-uid files (real images do)
    grep_code: int | None = None  # the answer of the sub-id probes, if not the default
    probes: dict[str, ProbeInstance] = field(default_factory=dict)
    room: Room = field(default_factory=lambda: Room(agent_dist=AGENT_D))

    def __post_init__(self) -> None:
        for name in self.listed:  # instances that exist before install: plain images
            self.instances[name] = LinuxWorld(systemd=False)

    def new_instance(self, name: str) -> LinuxWorld:
        # systemd starts only once wsl.conf asks for it and the instance has been restarted.
        world = LinuxWorld(
            systemd=False,
            sudo_present=self.sudo_present,
            grep_code=self.grep_code,
            setid_left=self.setid_left,
        )
        self.listed.append(name)
        self.instances[name] = world
        self.probes[name] = ProbeInstance()
        return world

    def responder(self, argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if self.fail_on is not None and self.fail_on in argv:
            return fail(1)
        if argv == ("wsl.exe", "--version"):
            return self.version
        if argv == ("wsl.exe", "--list", "--quiet"):
            return ok(u16("".join(n + "\r\n" for n in self.listed)))
        if argv == ("wsl.exe", "--list", "--verbose"):
            rows = "".join(f"  {n}  Stopped  2\r\n" for n in self.listed)
            return ok(u16("  NAME  STATE  VERSION\r\n" + rows))
        if argv[:2] == ("wsl.exe", "--import"):
            self.new_instance(argv[2])
            return ok()
        if argv[:2] == ("wsl.exe", "--terminate"):
            world = self.instances[argv[2]]
            self.probes[argv[2]].restart(world.files.get("/etc/wsl.conf", b""))
            conf = world.files.get("/etc/wsl.conf", b"")
            if b"[boot]\nsystemd = true\n" in conf:
                world.dirs.add("/run/systemd/system")
            # The agent's [boot] command runs its script at the next start: the rules load.
            boot = f"command = {agent_room.BOOT_PATH}\n".encode()
            if boot in conf and world.files.get(agent_room.BOOT_PATH) == agent_room.BOOT_SCRIPT:
                world.nft_loaded = True
                world.home_mounted = agent_room.DATA_PATH in world.dirs
                world.files[agent_room.READY_PATH] = b""
            return ok()
        if argv[:2] == ("wsl.exe", "-d") and argv[3:] == ("--exec", "/usr/bin/id", "-u"):
            # A plain session runs as wsl.conf's [user] default, root without one.
            conf = self.instances[argv[2]].files.get("/etc/wsl.conf", b"")
            default = next(
                (
                    line.removeprefix(b"default = ").decode()
                    for line in conf.splitlines()
                    if line.startswith(b"default = ")
                ),
                "root",
            )
            uid = 0 if default == "root" else self.instances[argv[2]].users.get(default)
            return fail(1) if uid is None else ok(f"{uid}\n".encode())
        launched = launch_argv(argv)
        if launched is not None and launched[0] in self.probes:
            return self.probes[launched[0]].start(launched[1], launched[2])
        if argv[:2] != ("wsl.exe", "-d") or argv[3] != "-u" or argv[5:8] != ("--exec", ENV, FIXED):
            return windows_side(argv, stdin)
        dist, user, cmd = argv[2], argv[4], argv[8:]
        if dist not in self.listed:
            return fail(1)
        world = self.instances[dist]
        answer = self.room.handle(dist, user, cmd)
        if answer is None:
            answer = self.probes.setdefault(dist, ProbeInstance()).handle(user, cmd, stdin)
        if answer is not None:
            return answer
        return world.handle(user, cmd, stdin)

    def made_by_kit(self, dist: str, user: str, role: str) -> LinuxWorld:
        """What the Windows half leaves: the user, wsl.conf and the marker."""
        world = self.new_instance(dist)
        agent = role == wi.AGENT
        world.users[user] = agent_room.AGENT_UID if agent else 1000
        boot = agent_room.BOOT_PATH if agent else ""
        world.files["/etc/wsl.conf"] = wi.wsl_conf(
            user, systemd=role == wi.RUNNER, boot_command=boot
        )
        world.files[wi.MARKER_PATH] = wi.marker(dist, role)
        if role == wi.RUNNER:
            world.dirs.add("/run/systemd/system")
        if agent:
            world.files[agent_room.BOOT_PATH] = agent_room.BOOT_SCRIPT
            world.meta[agent_room.BOOT_PATH] = ("root", 0o755)
            world.files[agent_room.NFT_PATH] = agent_room.NFT_RULES
            world.files[agent_room.SHELL_PATH] = agent_room.SHELL_SCRIPT
            world.meta[agent_room.SHELL_PATH] = ("root", 0o755)
            world.shells[user] = agent_room.SHELL_PATH
            world.homes[user] = agent_room.HOME_PATH
            for path, owner, mode in (
                (agent_room.VAULT_PATH, "root", 0o700),
                (agent_room.DATA_PATH, user, 0o700),
                (agent_room.HOME_PATH, "root", 0o755),
            ):
                world.dirs.add(path)
                world.meta[path] = (owner, mode)
            world.home_mounted = True
            world.files[agent_room.READY_PATH] = b""
            world.packages = True
            world.nft_loaded = True
        return world


def make(world: World, *, hashes: dict[str, str] | None = None) -> FakeHost:
    return FakeHost(
        responders=[world.responder],
        hashes={IMAGE_FILE: SHA} if hashes is None else hashes,
        files={PROBE_SRC: PROBE_DATA},
    )


def run_install(
    host: FakeHost,
    *,
    apply: bool = False,
    image_file: str | None = IMAGE_FILE,
    typed: str | None = CONFIRM,
    windows: WindowsHost = HOST,
    instances_dir: str = DIR,
    settings: li.Settings = SETTINGS,
    image: ImagePin | None = IMAGE,
) -> tuple[int, list[str], list[str]]:
    lines: list[str] = []
    asked: list[str] = []

    def ask(prompt: str) -> str:
        asked.append(prompt)
        if typed is None:
            raise EOFError
        return typed

    code = wi.install(
        windows,
        host,
        lines.append,
        ask,
        apply=apply,
        image_file=image_file,
        instances_dir=instances_dir,
        settings=settings,
        environ=ENVIRON,
        image=image,
    )
    return code, lines, asked


def _windows_steps(name: str, user: str) -> list[tuple[str, ...]]:
    inside = ("wsl.exe", "-d", name, "-u", "root", "--exec", ENV, FIXED)
    # The agent instance: the counter-test's changes while interop is still on.
    counter = [
        (*inside, "dd", f"of={PROBE_PATH}", "conv=excl", "status=none"),
        (*inside, "chmod", "0755", FOLDER, PROBE_PATH),
        (*inside, "rm", "-rf", "--", FOLDER),
        write_new(inside, wp.RECORD_PATH),
        (*inside, "chown", "root:root", wp.RECORD_PATH),
        (*inside, "chmod", "0644", wp.RECORD_PATH),
    ]
    apt = (*inside, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get")
    hardening = [
        (*apt, "update"),
        (*apt, "upgrade", "--yes"),
        (*apt, "install", "--yes", "--no-install-recommends", *agent_room.AGENT_PACKAGES),
        (*inside, "python3", "-I", "-c", agent_room.PRIVILEGED_SCRIPT, "strip"),
        under_umask(inside, CLOSED, "tee", agent_room.NFT_PATH),
        (*inside, "chown", "root:root", agent_room.NFT_PATH),
        (*inside, "chmod", "0644", agent_room.NFT_PATH),
        under_umask(inside, CLOSED, "tee", agent_room.BOOT_PATH),
        (*inside, "chown", "root:root", agent_room.BOOT_PATH),
        (*inside, "chmod", "0755", agent_room.BOOT_PATH),
        under_umask(inside, CLOSED, "tee", agent_room.SHELL_PATH),
        (*inside, "chown", "root:root", agent_room.SHELL_PATH),
        (*inside, "chmod", "0755", agent_room.SHELL_PATH),
    ]
    uid = (
        ("--uid", str(agent_room.AGENT_UID), "-K", "SUB_UID_COUNT=0", "-K", "SUB_GID_COUNT=0")
        if name == AGENT_D
        else ()
    )
    shell = agent_room.SHELL_PATH if name == AGENT_D else "/bin/sh"
    agent = name == AGENT_D
    home = ("--no-create-home", "--home-dir", agent_room.HOME_PATH) if agent else ("--create-home",)
    folders = [
        (*inside, "install", "-d", "-m", "0700", "-o", "root", "-g", "root", agent_room.VAULT_PATH),
        (*inside, "install", "-d", "-m", "0700", "-o", user, "-g", user, agent_room.DATA_PATH),
        (*inside, "install", "-d", "-m", "0755", "-o", "root", "-g", "root", agent_room.HOME_PATH),
    ]
    upgrade = [(*apt, "update"), (*apt, "upgrade", "--yes")]
    return [
        ("wsl.exe", "--import", name, DIR + "\\" + name, IMAGE_FILE, "--version", "2"),
        (*inside, "useradd", *home, "--user-group", *uid, "--shell", shell, user),
        *(folders + counter + hardening if agent else upgrade),
        under_umask(inside, CLOSED, "tee", "/etc/wsl.conf"),
        (*inside, "chown", "root:root", "/etc/wsl.conf"),
        (*inside, "chmod", "0644", "/etc/wsl.conf"),
        under_umask(inside, CLOSED, "tee", wi.MARKER_PATH),
        (*inside, "chown", "root:root", wi.MARKER_PATH),
        (*inside, "chmod", "0644", wi.MARKER_PATH),
        ("wsl.exe", "--terminate", name),
    ]


# The Windows half: the instances folder, then five steps for each instance. The Linux half
# follows, all in the runner.
MAKE_DIR = ("make-folder", DIR)
WINDOWS_STEPS = [MAKE_DIR, *_windows_steps(AGENT_D, AGENT_U), *_windows_steps(RUNNER_D, RUNNER_U)]
RUNNER_ROOT = ("wsl.exe", "-d", RUNNER_D, "-u", "root", "--exec", ENV, FIXED)


def is_counter(argv: tuple[str, ...]) -> bool:
    return any(FOLDER in a or wp.RECORD_PATH in a for a in argv)


def linux_steps(calls: list[tuple[str, ...]]) -> list[tuple[str, ...]]:
    return calls[len(WINDOWS_STEPS) :]


# --- the written files -----------------------------------------------------------------------


def test_written_wsl_conf_passes_the_real_doctor_parser() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    runner = world.made_by_kit(RUNNER_D, RUNNER_U, wi.RUNNER)
    # The one thing of the Linux half doctor looks at here: the vault's mount point.
    runner.files[vault.UNIT_PATH] = vault.unit(1000)
    host = make(world)
    checks = doctor(HOST, lambda argv: host.run(list(argv)))
    status = {c.name: c.status for c in checks}
    assert status["agent_automount_off"] == "ok"
    assert status["agent_interop_off"] == "ok"
    assert all(s == "ok" for s in status.values()), status


def test_wsl_conf_content() -> None:
    text = wi.wsl_conf("alice").decode("ascii")
    assert "[boot]" not in text  # the agent instance starts no systemd
    assert "[automount]\nenabled = false\n" in text
    assert "[interop]\nenabled = false\nappendWindowsPath = false\n" in text
    assert "[user]\ndefault = alice\n" in text


def test_runner_wsl_conf_starts_systemd_and_keeps_fstab_off() -> None:
    text = wi.wsl_conf("bob", systemd=True).decode("ascii")
    assert "[boot]\nsystemd = true\n" in text
    assert "mountFsTab = false\n" in text and "[interop]\nenabled = false\n" in text


@pytest.mark.parametrize("user", ["root", "Alice", "a b", "", "x;y"])
def test_wsl_conf_refuses_bad_user(user: str) -> None:
    with pytest.raises(wi.InstallRefusedError):
        wi.wsl_conf(user)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (VERSION_OUT, (2, 6, 3)),
        (b"\xff\xfe" + u16("WSL version: 2.0.14.0\r\n"), (2, 0, 14)),
        (u16("Version de WSL : 10.20.30\r\n"), (10, 20, 30)),
        (u16("no number\r\n2.6.3\r\n"), None),
        (u16(""), None),
        (b"\x00", None),
    ],
)
def test_parse_wsl_version(raw: bytes, expected: tuple[int, int, int] | None) -> None:
    assert wi.parse_wsl_version(raw) == expected


# --- the dry run -----------------------------------------------------------------------------


def test_dry_run_prints_every_step_in_order_and_changes_nothing() -> None:
    host = make(World())
    code, lines, asked = run_install(host)
    assert code == 0
    assert asked == []
    assert host.changing_calls() == []
    runs = [line.removeprefix("  run: ") for line in lines if line.startswith("  run: ")]
    # Right after each import, before anything is written: the folders root writes into.
    for name, folders in ((AGENT_D, windows.AGENT_FOLDERS), (RUNNER_D, linux.ROOT_FOLDERS)):
        inside = ("wsl.exe", "-d", name, "-u", "root", "--exec", ENV, FIXED)
        probe = wi.display([*inside, *windows.folder_probe(folders)])
        assert runs[runs.index(probe) - 1].startswith(f"wsl.exe --import {name} ")
        runs.remove(probe)
    # The counter-test is an action of install, described rather than shown as commands.
    commands = [c for c in WINDOWS_STEPS[1:] if not is_counter(c)]
    assert any(line.startswith("step 8: counter-test: start whoami.exe as alice") for line in lines)
    assert any(
        line.startswith("  starts, as alice: wsl.exe -d lab-agents -u alice --exec")
        for line in lines
    )
    assert any(
        line.startswith(f"checked: {PROBE_SRC} is a Windows program signed") for line in lines
    )
    assert f"  makes the folder {DIR} (and any missing parent)" in lines
    assert runs[: len(commands)] == [wi.display(list(step)) for step in commands]
    prefix = wi.display(list(RUNNER_ROOT))
    # Root does all of it but the folders inside the ledger folder: their owner makes those.
    theirs = prefix.replace("-u root", f"-u {RUNNER_U}")
    assert all(r.startswith((prefix, theirs)) for r in runs[len(commands) :])
    for r in runs[len(commands) :]:
        assert r.startswith(theirs) or f" {linux.LEDGER_DIR}/" not in r, r
    assert len(runs) > len(commands) + 10  # the Linux half follows
    assert "  writes /etc/wsl.conf in lab-agents:" in lines
    assert "    | default = alice" in lines
    assert "    | role=runner" in lines
    assert "    | systemd = true" in lines
    assert f"checked: user {RUNNER_U} is made by the Windows half" in lines
    assert not any("useradd" in r for r in runs[len(commands) :])
    assert lines[-1].startswith("last: doctor")
    assert any("only if this exits with 1" in x and "/etc/subuid" in x for x in lines)


def test_dry_run_without_image_file_shows_the_manual_download() -> None:
    host = make(World())
    code, lines, _ = run_install(host, image_file=None)
    assert code == 0
    assert host.changing_calls() == []
    manual = [line for line in lines if line.startswith("manual: ")]
    assert any("curl.exe" in line and IMAGE.url in line for line in manual)
    assert any(SHA in line for line in manual)


def test_no_step_runs_without_apply_whatever_the_host() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    host = make(world)
    run_install(host)
    assert host.changing_calls() == []


# --- refusals before any change --------------------------------------------------------------


def test_unpinned_image_is_refused() -> None:
    host = make(World())
    code, lines, _ = run_install(host, image=None)
    assert code == 1
    assert "no image is pinned" in lines[-1]
    assert host.changing_calls() == []


def test_mismatching_image_is_refused() -> None:
    host = make(World(), hashes={IMAGE_FILE: "cd" * 32})
    code, lines, _ = run_install(host, apply=True)
    # Both hashes are shown: the one found and the pinned one.
    assert code == 1
    assert lines[-1] == f"refused: the image file has SHA-256 {'cd' * 32}, not the pinned {SHA}"
    assert host.changing_calls() == []


def test_unreadable_image_is_refused() -> None:
    host = make(World(), hashes={})
    code, _, _ = run_install(host)
    assert code == 1


@pytest.mark.parametrize("path", ["invented-linux.tar", "C:\\a\\..\\b", "\\\\server\\share\\x"])
def test_bad_image_path_is_refused(path: str) -> None:
    host = make(World(), hashes={path: SHA})
    code, _, _ = run_install(host, image_file=path)
    assert code == 1


@pytest.mark.parametrize(
    "folder", ["", "relative\\dir", "C:\\a\\..\\b", "C:\\a\\b.", 'C:\\x"y', "C:\\a\\b\\"]
)
def test_bad_instances_dir_is_refused(folder: str) -> None:
    host = make(World())
    code, _, _ = run_install(host, instances_dir=folder)
    assert code == 1
    assert host.calls == []


@pytest.mark.parametrize(
    "windows",
    [
        replace(HOST, agent_distribution="bad name"),
        replace(HOST, runner_user="root"),
        replace(HOST, agent_user="-x"),
        replace(HOST, runner_distribution=AGENT_D.upper()),
    ],
)
def test_bad_names_are_refused(windows: WindowsHost) -> None:
    host = make(World())
    code, _, _ = run_install(host, windows=windows)
    assert code == 1
    assert host.calls == []


@pytest.mark.parametrize(
    "version",
    [fail(1), ok(u16("WSL version: 1.2.5.0\r\n")), ok(u16("WSL version\r\n")), ok(b"\x00")],
)
def test_missing_old_or_unreadable_wsl_is_refused(version: CommandResult) -> None:
    host = make(World(version=version))
    code, _, _ = run_install(host)
    assert code == 1
    assert host.changing_calls() == []


def test_existing_instance_not_made_by_the_kit_is_refused() -> None:
    world = World(listed=[AGENT_D])
    host = make(world)
    code, lines, asked = run_install(host, apply=True)
    assert code == 1 and "no marker of this kit" in lines[-1]
    assert asked == [] and host.changing_calls() == []
    # An instance that existed before may hold anything: no removal command is offered.
    assert not any("--unregister" in line for line in lines)
    assert "docs/install-windows.md (removal)" in lines[-1]


def test_existing_instance_with_wrong_marker_is_refused() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.instances[AGENT_D].files[wi.MARKER_PATH] = wi.marker(AGENT_D, wi.RUNNER)
    host = make(world)
    code, _, _ = run_install(host, apply=True)
    assert code == 1 and host.changing_calls() == []


def test_existing_kit_instance_that_is_not_intact_is_refused() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.instances[AGENT_D].files["/etc/wsl.conf"] = b"[automount]\nenabled = true\n"
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 1 and "not intact" in lines[-1]
    assert host.changing_calls() == []


@pytest.mark.parametrize(
    ("name", "role", "user", "folder"),
    [(AGENT_D, wi.AGENT, AGENT_U, "/usr/local/sbin"), (RUNNER_D, wi.RUNNER, RUNNER_U, "/opt")],
)
def test_an_existing_instance_with_a_loose_folder_is_refused_before_any_change(
    name: str, role: str, user: str, folder: str
) -> None:
    world = World()
    world.made_by_kit(name, user, role)
    world.instances[name].dirs.add(folder)
    world.instances[name].meta[folder] = ("root", 0o777)
    host = make(world)
    for apply in (False, True):
        code, lines, _ = run_install(host, apply=apply)
        assert code == 1 and f"{folder} in {name} is not a folder of root's" in lines[-1]
    assert host.changing_calls() == []


@pytest.mark.parametrize(("name", "folder"), [(AGENT_D, "/etc"), (RUNNER_D, "/usr/local/bin")])
def test_a_new_instance_is_checked_after_its_import_and_before_any_write(
    name: str, folder: str
) -> None:
    world = World()
    original = world.new_instance

    def loose(made_name: str) -> LinuxWorld:
        made = original(made_name)
        if made_name == name:
            made.dirs.add(folder)
            made.meta[folder] = ("root", 0o777)
        return made

    world.new_instance = loose  # type: ignore[method-assign]
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 1
    assert any(f"{folder} in {name} is not a folder of root's" in line for line in lines)
    # Nothing was done in that instance but its import.
    assert [c for c in host.changing_calls() if "-d" in c and c[c.index("-d") + 1] == name] == []


def test_instance_differing_only_in_case_is_refused() -> None:
    host = make(World(listed=[AGENT_D.upper()]))
    code, lines, _ = run_install(host)
    assert code == 1 and "other case" in lines[-1]


def test_existing_folder_is_refused() -> None:
    host = make(World())
    host.paths.add(DIR + "\\" + RUNNER_D)
    code, lines, _ = run_install(host, apply=True)
    assert code == 1 and "nothing is overwritten" in lines[-1]
    assert host.changing_calls() == []


def test_unreadable_listing_is_refused() -> None:
    world = World()
    host = FakeHost(
        responders=[
            lambda argv, _: fail(1) if argv == ("wsl.exe", "--list", "--quiet") else None,
            world.responder,
        ],
        hashes={IMAGE_FILE: SHA},
    )
    code, _, _ = run_install(host)
    assert code == 1


# --- applying --------------------------------------------------------------------------------


def test_apply_runs_both_halves_in_order_then_doctor() -> None:
    world = World()
    host = make(world)
    code, lines, asked = run_install(host, apply=True)
    assert code == 0, lines
    assert len(asked) == 1 and CONFIRM in asked[0]
    changes = host.changing_calls()
    assert changes[: len(WINDOWS_STEPS)] == WINDOWS_STEPS
    assert all(argv[:8] == RUNNER_ROOT for argv in linux_steps(changes))
    agent, runner = world.instances[AGENT_D], world.instances[RUNNER_D]
    assert agent.files["/etc/wsl.conf"] == wi.wsl_conf(AGENT_U, boot_command=agent_room.BOOT_PATH)
    assert runner.files["/etc/wsl.conf"] == wi.wsl_conf(RUNNER_U, systemd=True)
    # The kit, podman and the output area are in the runner instance only.
    assert agent.podman is None and runner.podman is not None
    assert linux.KIT_PIN_PATH in runner.files and linux.KIT_PIN_PATH not in agent.files
    assert runner.mounted and not agent.mounted
    assert lines[-1].startswith("install: done")
    for name in ALL_CHECK_NAMES:
        assert f"ok      {name}" in lines


def test_the_linux_half_runs_after_systemd_is_on() -> None:
    world = World()
    host = make(world)
    run_install(host, apply=True)
    calls = [argv for argv, _ in host.calls]
    terminate = calls.index(("wsl.exe", "--terminate", RUNNER_D))
    # The upgrade at the instance's creation needs no systemd; the kit's packages do.
    podman = next(i for i, a in enumerate(calls) if "podman" in a and "install" in a)
    assert terminate < podman


@pytest.mark.parametrize("typed", ["", "yes", AGENT_D, f"{RUNNER_D} {AGENT_D}", None])
def test_apply_needs_the_exact_typed_confirmation(typed: str | None) -> None:
    host = make(World())
    code, lines, asked = run_install(host, apply=True, typed=typed)
    assert code == 1 and "confirmation" in lines[-1]
    assert len(asked) == 1
    assert host.changing_calls() == []


def test_apply_needs_the_image_file() -> None:
    host = make(World())
    code, lines, asked = run_install(host, apply=True, image_file=None)
    assert code == 1 and "--image-file" in lines[-1]
    assert asked == [] and host.changing_calls() == []


def test_apply_stops_at_the_first_failing_step() -> None:
    world = World(fail_on="update")
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 2
    # The agent instance's own apt update is the first step with that word.
    agent_root = ("wsl.exe", "-d", AGENT_D, "-u", "root", "--exec", ENV, FIXED)
    update = (*agent_root, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update")
    first = WINDOWS_STEPS.index(update)
    assert host.changing_calls() == WINDOWS_STEPS[: first + 1]
    assert any("was removed." in line for line in lines)


def test_apply_refuses_an_image_that_changed_after_the_plan() -> None:
    world = World()
    host = make(world)
    original = host.sha256
    seen = {"n": 0}

    def changing_hash(path: str) -> str | None:
        seen["n"] += 1
        return original(path) if seen["n"] == 1 else "cd" * 32

    host.sha256 = changing_hash  # type: ignore[method-assign]
    code, lines, _ = run_install(host, apply=True)
    assert code == 1 and "changed" in lines[-1]
    assert host.changing_calls() == []


def test_apply_on_an_intact_install_creates_and_overwrites_nothing() -> None:
    world = World()
    host = make(world)
    assert run_install(host, apply=True)[0] == 0
    host.calls.clear()
    host.hashes.clear()  # no image is needed: nothing is created
    code, lines, _ = run_install(host, apply=True, image_file=None)
    assert code == 0, lines
    changes = host.changing_calls()
    assert not any("--import" in a or "dd" in a or "useradd" in a for a in changes), changes


def test_apply_with_one_intact_instance_creates_only_the_other() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 0, lines
    steps = [MAKE_DIR, *_windows_steps(RUNNER_D, RUNNER_U)]
    assert host.changing_calls()[: len(steps)] == steps


def test_a_kept_runner_instance_gets_only_the_linux_half() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.made_by_kit(RUNNER_D, RUNNER_U, wi.RUNNER)  # e.g. a Linux half that failed before
    host = make(world, hashes={})
    code, lines, _ = run_install(host, apply=True, image_file=None)
    assert code == 0, lines
    changes = host.changing_calls()
    assert changes and all(argv[:8] == RUNNER_ROOT for argv in changes)


def test_the_agent_instance_gets_nothing_of_the_linux_half() -> None:
    world = World()
    host = make(world)
    run_install(host, apply=True)
    agent_changes = [a for a in host.changing_calls() if AGENT_D in a]
    assert agent_changes == _windows_steps(AGENT_D, AGENT_U)


def test_an_existing_instances_folder_is_not_made_again() -> None:
    world = World()
    host = make(world)
    host.paths.add(DIR)
    code, lines, _ = run_install(host, apply=True)
    assert code == 0, lines
    assert MAKE_DIR not in host.changing_calls()


def test_apply_reports_a_failing_doctor() -> None:
    world = World()

    def no_podman(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return fail(1) if "podman" in argv and "info" in argv else None

    host = FakeHost(
        responders=[no_podman, world.responder],
        hashes={IMAGE_FILE: SHA},
        files={PROBE_SRC: PROBE_DATA},
    )
    code, lines, _ = run_install(host, apply=True)
    assert code == 1
    assert "wrong   runner_podman_rootless" in lines


def test_no_file_of_an_instance_is_ever_writable_by_others_whatever_the_umask() -> None:
    world = World()
    original = world.new_instance

    def loose(name: str) -> LinuxWorld:
        made = original(name)
        made.loose_umask = True
        return made

    world.new_instance = loose  # type: ignore[method-assign]
    code, lines, _ = run_install(make(world), apply=True)
    assert code == 0, lines
    assert {d: w.ever_writable for d, w in world.instances.items()} == {
        d: set() for d in world.instances
    }


def test_commands_are_lists_and_no_shell_is_used() -> None:
    host = make(World())
    run_install(host, apply=True)
    for argv, _ in host.calls:
        if argv == MAKE_DIR:
            continue  # made by install itself, no command
        if argv == SIGNATURE_ARGV:
            continue  # the probe's signature, read by PowerShell (a fixed script of the kit)
        assert argv[0] == "wsl.exe"
        if launch_argv(argv) is not None:
            assert argv[12] == PROBE_PATH  # the counter-test: the wrapper starts the probe itself
            continue
        if argv[3:] == ("--exec", "/usr/bin/id", "-u"):
            continue  # doctor: who a plain session runs as (no -u on purpose)
        if argv[1] == "-d":
            # Inside an instance: always --exec, so no shell of the instance reads the line.
            assert argv[3] == "-u" and argv[5:8] == ("--exec", ENV, FIXED), argv
            assert "--" not in argv[:8]
        shells = {"sh", "bash", "cmd", "cmd.exe", "powershell.exe"} & set(argv)
        if shells:
            # The shells are doctor's fixed probes, texts of the kit.
            assert argv[8:] in {
                ("sh", "-c", SUDO_PROBE),
                ("sh", "-c", windows.MOUNT_TABLES_SCRIPT),
            }, argv


# --- recovery and guards ---------------------------------------------------------------------


def test_minimal_image_without_sudo_installs() -> None:
    world = World(sudo_present=False)
    code, lines, _ = run_install(make(world), apply=True)
    assert code == 0, lines
    assert "ok      agent_user_no_sudo" in lines


def test_image_with_sudo_still_needs_sudo_refused() -> None:
    world = World(sudo_present=True)
    code, lines, _ = run_install(make(world), apply=True)
    assert code == 0, lines  # the fake's sudo -n true exits 1: refused, as on a real host


def test_failed_step_explains_removal_of_what_was_made() -> None:
    world = World(fail_on="update")
    code, lines, _ = run_install(make(world), apply=True)
    assert code == 2
    # Both instances were created by this run and hold nothing yet: removal may be offered.
    # The agent's apt update fails first: only the agent instance was made by this run.
    assert f"remove:   wsl.exe --unregister {AGENT_D}" in lines
    assert f"remove:   wsl.exe --unregister {RUNNER_D}" not in lines
    assert lines[-1].startswith("failed: step ") and "update the package lists" in lines[-1]


def test_a_transient_failure_on_an_intact_pair_never_suggests_removal() -> None:
    """A re-run whose apt-get fails must not offer to unregister the runner instance, which
    holds the ledger (review finding: it did)."""
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.made_by_kit(RUNNER_D, RUNNER_U, wi.RUNNER)
    world.fail_on = "update"
    code, lines, _ = run_install(make(world), apply=True)
    assert code == 2
    assert not any("--unregister" in line or line.startswith("remove:") for line in lines)
    assert any("run install" in line and "again" in line and RUNNER_D in line for line in lines)


def test_failed_doctor_explains_removal() -> None:
    world = World()

    def no_podman(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return fail(1) if "podman" in argv and "info" in argv else None

    host = FakeHost(
        responders=[no_podman, world.responder],
        hashes={IMAGE_FILE: SHA},
        files={PROBE_SRC: PROBE_DATA},
    )
    code, lines, _ = run_install(host, apply=True)
    assert code == 1
    assert f"remove:   wsl.exe --unregister {RUNNER_D}" in lines


def test_not_intact_instance_explains_removal() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.instances[AGENT_D].files["/etc/wsl.conf"] = b"[automount]\nenabled = true\n"
    code, lines, _ = run_install(make(world))
    assert code == 1 and "not intact" in lines[-1] and "airlock doctor" in lines[-1]
    assert not any(line.startswith("remove:") for line in lines)


@pytest.mark.parametrize("probe", [2, 127, 255])
def test_unless_probe_that_could_not_run_stops(probe: int) -> None:
    world = World(grep_code=probe)
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 2
    assert not any("usermod" in argv for argv in host.changing_calls())
    assert "could not be checked" in lines[-1]


def test_download_line_is_safe_in_cmd_and_powershell() -> None:
    _, lines, _ = run_install(make(World()), image_file=None)
    line = next(x for x in lines if "curl.exe" in x)
    command = line.removeprefix("manual: ").strip()
    assert command == "curl.exe --fail --location --output image.tar " + IMAGE.url
    for special in "%$&|<>^`'\"();,!@{}[]":
        assert special not in command


def test_unsafe_url_is_refused_before_printing() -> None:
    image = replace(IMAGE, url="https://images.example.org/%USERNAME%/a")
    code, lines, _ = run_install(make(World()), image_file=None, image=image)
    assert code == 1
    assert not any("curl.exe" in line for line in lines)


def test_unsafe_checksums_address_is_refused_before_printing() -> None:
    image = replace(IMAGE, checksums="https://images.example.org/%USERNAME%/SHA256SUMS")
    code, lines, _ = run_install(make(World()), image_file=None, image=image)
    assert code == 1
    assert not any("USERNAME" in line for line in lines)


def test_dry_run_shows_what_the_owner_compares() -> None:
    """The address, the pinned hash, the vendor's own list, and the file found with its hash."""
    _, lines, _ = run_install(make(World()))
    assert f"checked: pinned image {IMAGE.name}: {IMAGE.url}" in lines
    assert (
        f"checked: its pinned SHA-256 is {SHA}; compare it with the vendor's own list at"
        f" {IMAGE.checksums}" in lines
    )
    assert f"checked: image file {IMAGE_FILE} has SHA-256 {SHA}, the pinned one" in lines


# --- the counter-test of the launch probe ----------------------------------------------------


def agent_results(world: World, host: FakeHost) -> dict[str, str]:
    """The agent part of selftest, on the host install left."""
    config = SimpleNamespace(windows_host=lambda: HOST)
    results = ws.agent_selftest(
        config,  # type: ignore[arg-type]
        host,
        environ=ENVIRON,
        listen=world.room.listen,
        port=40123,
    )
    return {r.name: r.status for r in results}


def test_every_caller_of_doctor_gives_the_set_uid_listing_its_limit() -> None:
    world = World()
    host = make(world)
    two = [windows.LISTING_TIMEOUT] * 2  # one per instance
    assert run_install(host, apply=True)[0] == 0  # doctor at the end
    assert host.listing_limits() == two
    assert run_install(host)[0] == 0  # doctor of the instances that exist, before the plan
    assert host.listing_limits() == two
    agent_results(world, host)  # selftest
    assert host.listing_limits() == two
    wu.check_instances(HOST, host)  # update, before anything
    assert host.listing_limits() == two
    wu._Parts(HOST, host, SETTINGS.expected()).checks()  # update, after the change
    assert host.listing_limits() == two


def _with_probe(world: World, probe: ProbeInstance) -> Callable[[str], LinuxWorld]:
    original = world.new_instance

    def new_instance(name: str) -> LinuxWorld:
        made = original(name)
        if name == AGENT_D:
            world.probes[name] = probe
        return made

    return new_instance


def test_counter_test_starts_the_probe_before_lockdown_and_records_it() -> None:
    world = World()
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 0, lines
    probe = world.probes[AGENT_D]
    # Started as the agent user while interop was still on, then removed.
    assert probe.log == [(AGENT_U, ("launch", PROBE_PATH))]
    assert probe.files[wp.RECORD_PATH] == f"counter_test started sha256={PROBE_SHA}\n".encode()
    assert PROBE_PATH not in probe.files and FOLDER not in probe.folders
    assert wp.RECORD_PATH not in world.probes[RUNNER_D].files  # only the agent instance
    assert any("counter-test: launch probe: started, exit 0" in line for line in lines)
    # After the restart interop is off: the same probe is refused, and the record shows that it
    # would have started. The whole agent part of selftest passes on this host.
    assert set(agent_results(world, host).values()) == {"ok"}
    assert len(probe.log) == 2


def test_a_counter_test_that_does_not_start_never_stops_install() -> None:
    world = World()
    world.new_instance = _with_probe(world, ProbeInstance(launch=REFUSAL))  # type: ignore[method-assign]
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 0, lines
    agent = world.instances[AGENT_D]
    assert agent.files["/etc/wsl.conf"] == wi.wsl_conf(
        AGENT_U, boot_command=agent_room.BOOT_PATH
    )  # locked down as before
    record = world.probes[AGENT_D].files[wp.RECORD_PATH]
    assert record == f"counter_test refused_silent sha256={PROBE_SHA}\n".encode()
    statuses = agent_results(world, host)
    assert statuses["agent_programs_counter_test"] == "failed"  # a refusal proved nothing


def test_an_unrecorded_counter_test_never_stops_install() -> None:
    world = World(fail_on=f"of={wp.RECORD_PATH}")
    code, lines, _ = run_install(make(world), apply=True)
    assert code == 0, lines
    assert any("could not be recorded" in line for line in lines)


@pytest.mark.parametrize(
    ("files", "signature", "reason"),
    [
        ({}, SIGNED, "cannot be read"),
        ({PROBE_SRC: b"MZ not a program"}, SIGNED, "is not a Windows program"),
        ({PROBE_SRC: PROBE_DATA}, ok(b"NotSigned|\r\n"), "not validly signed"),
        ({PROBE_SRC: PROBE_DATA}, ok(b"Valid|CN=Someone, O=Other Corp, C=US\r\n"), "not validly"),
        ({PROBE_SRC: PROBE_DATA}, fail(1), "not validly signed"),
    ],
)
def test_install_without_a_verified_probe_is_refused(
    files: dict[str, bytes], signature: CommandResult, reason: str
) -> None:
    def signed(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return signature if argv == SIGNATURE_ARGV else None

    world = World()
    host = FakeHost(responders=[signed, world.responder], hashes={IMAGE_FILE: SHA}, files=files)
    code, lines, _ = run_install(host, apply=True)
    assert code == 1
    assert lines[-1].startswith("refused: the counter-test cannot run:") and reason in lines[-1]
    assert host.changing_calls() == []


def test_a_kept_agent_instance_needs_no_probe() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    host = make(world)
    host.files.clear()
    code, lines, _ = run_install(host)
    assert code == 0, lines
    assert not any("counter-test" in line for line in lines)


def test_a_failed_import_is_not_offered_for_removal() -> None:
    """Round 9: an instance counts as created only once its import ran; a failed import (or a
    name that appeared after planning) gets no unregister advice."""
    world = World()

    def no_import(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return fail(1) if argv[:2] == ("wsl.exe", "--import") else None

    host = FakeHost(
        responders=[no_import, world.responder],
        hashes={IMAGE_FILE: SHA},
        files={PROBE_SRC: PROBE_DATA},
    )
    code, lines, _ = run_install(host, apply=True)
    assert code != 0
    assert not any("--unregister" in line for line in lines), lines


def test_the_agent_instance_is_upgraded_once_and_stripped() -> None:
    world = World(setid_left=True)
    code, lines, _ = run_install(make(world), apply=True)
    assert code == 0, lines
    assert not world.instances[AGENT_D].setid_left
    assert any("upgrade every package in lab-agents, once" in line for line in lines)


def test_the_runner_instance_is_upgraded_once_and_stripped_after_its_packages() -> None:
    world = World(setid_left=True)
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 0, lines
    assert not world.instances[RUNNER_D].setid_left
    calls = [argv for argv, _ in host.calls if RUNNER_D in argv]
    assert sum("upgrade" in argv for argv in calls) == 1
    strip = next(i for i, a in enumerate(calls) if "strip" in a)
    packages = next(i for i, a in enumerate(calls) if "apt-get" in a and "podman" in a)
    assert packages < strip
    assert calls[strip][-4:] == ("strip", "system", "/usr/bin/newuidmap", "/usr/bin/newgidmap")


def test_a_kept_runner_instance_is_stripped_again_but_not_upgraded() -> None:
    world = World(setid_left=True)
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.instances[AGENT_D].setid_left = False
    world.made_by_kit(RUNNER_D, RUNNER_U, wi.RUNNER)  # stopped before the strip
    host = make(world, hashes={})
    code, lines, _ = run_install(host, apply=True, image_file=None)
    assert code == 0, lines
    assert not world.instances[RUNNER_D].setid_left
    assert not any("upgrade" in argv for argv, _ in host.calls)


def test_an_installed_pair_without_git_gets_it_with_the_same_wheel_and_no_image() -> None:
    """What docs/install-windows.md tells the owner of an install from before git."""
    world = World()
    host = make(world)
    assert run_install(host, apply=True)[0] == 0
    runner = world.instances[RUNNER_D]
    runner.git, runner.absent = None, {"git"}
    runner.dirs.remove(zone.CODE_DIR)
    runner.dirs.remove(zone.DATA_DIR)
    before = len(host.changing_calls())
    code, lines, _ = run_install(host, apply=True, image_file=None)
    assert code == 0, lines
    again = host.changing_calls()[before:]
    assert again and all(argv[:8] == RUNNER_ROOT for argv in again)
    assert any("apt-get" in argv and "git" in argv for argv in again)
    assert not any("upgrade" in argv for argv in again)
    assert runner.git is not None and {zone.CODE_DIR, zone.DATA_DIR} <= set(runner.dirs)


def test_an_installed_pair_whose_image_brought_git_runs_no_apt() -> None:
    world = World()
    host = make(world)
    assert run_install(host, apply=True)[0] == 0
    runner = world.instances[RUNNER_D]
    runner.dirs.remove(zone.CODE_DIR)
    runner.dirs.remove(zone.DATA_DIR)
    before = len(host.changing_calls())
    code, lines, _ = run_install(host, apply=True, image_file=None)
    assert code == 0, lines
    again = host.changing_calls()[before:]
    assert not any("apt-get" in argv for argv in again), again
    assert {zone.CODE_DIR, zone.DATA_DIR} <= set(runner.dirs)
