"""`install` for Windows against a fake host: every step, every refusal, the dry run."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace

import pytest
from fakehost import FakeHost, fail, ok, u16

from agent_airlock.config import WindowsHost, WindowsImage
from agent_airlock.hosts import windows_install as wi
from agent_airlock.hosts.windows import CHECK_NAMES, SUDO_PROBE, CommandResult, doctor

AGENT_D = "lab-agents"
RUNNER_D = "lab-runner"
AGENT_U = "alice"
RUNNER_U = "bob"
SHA = "ab" * 32
IMAGE = WindowsImage("invented-linux", "https://images.example.org/invented-linux.tar", SHA)
HOST = WindowsHost(AGENT_D, RUNNER_D, AGENT_U, RUNNER_U, IMAGE)
DIR = "C:\\Airlock\\instances"
IMAGE_FILE = "C:\\Downloads\\invented-linux.tar"
CONFIRM = f"{AGENT_D} {RUNNER_D}"
MOUNTS = b"none / ext4 rw,relatime 0 0\nproc /proc proc rw,nosuid 0 0\n"
PODMAN_OK = json.dumps({"host": {"security": {"rootless": True}}}).encode()
# The form observed from a real wsl.exe (localized label, no byte order mark).
VERSION_OUT = u16("WSL-Version: 2.6.3.0\r\nKernelversion: 6.6.87.2-1\r\n")


@dataclass
class World:
    """A simulated host whose state follows the changes install makes."""

    listed: list[str] = field(default_factory=list)
    files: dict[tuple[str, str], bytes] = field(default_factory=dict)
    users: dict[str, str] = field(default_factory=dict)
    podman: set[str] = field(default_factory=set)
    version: CommandResult = field(default_factory=lambda: ok(VERSION_OUT))
    fail_on: str | None = None  # a word: the first command holding it fails
    subuid_present: bool = False
    sudo_present: bool = False  # a minimal image has no sudo
    grep_code: int | None = None  # the answer of the sub-id probe, if not the default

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
            self.listed.append(argv[2])
            return ok()
        if argv[:2] == ("wsl.exe", "--terminate"):
            return ok()
        if argv[:2] != ("wsl.exe", "-d") or argv[3] != "-u" or argv[5] != "--exec":
            return None
        dist, user, cmd = argv[2], argv[4], argv[6:]
        if dist not in self.listed:
            return fail(1)
        return self.inside(dist, user, cmd, stdin)

    def inside(
        self, dist: str, user: str, cmd: tuple[str, ...], stdin: bytes | None
    ) -> CommandResult | None:
        if cmd == ("cat", "/proc/mounts"):
            return ok(MOUNTS)
        if cmd[0] == "cat":
            data = self.files.get((dist, cmd[1]))
            return fail(1) if data is None else ok(data)
        if cmd[0] == "tee":
            assert stdin is not None
            self.files[(dist, cmd[1])] = stdin
            return ok(stdin)
        if cmd[0] == "useradd":
            self.users[dist] = cmd[-1]
            return ok()
        if cmd[0] == "env" and "install" in cmd:
            self.podman.add(dist)
            return ok()
        if cmd[0] in ("env", "usermod"):
            return ok()
        if cmd[0] == "grep":
            if self.grep_code is not None:
                return CommandResult(self.grep_code, b"", b"")
            return ok() if self.subuid_present else fail(1)
        if cmd[:2] == ("sh", "-c"):
            return ok(b"present\n" if self.sudo_present else b"absent\n")
        if cmd[:2] == ("id", "-u"):
            return ok(b"1000\n") if self.users.get(dist) == cmd[2] else fail(1)
        if cmd[0] == "id":
            return ok(cmd[2].encode() + b"\n") if cmd[1] == "-nG" else ok(b"1000\n")
        if cmd[:2] == ("sudo", "-n"):
            return fail(1)
        if cmd[:2] == ("ls", "-A"):
            return ok(b"wsl\n")
        if cmd[0] == "podman":
            return ok(PODMAN_OK) if dist in self.podman else fail(127)
        return None

    def made_by_kit(self, dist: str, user: str, role: str) -> None:
        self.listed.append(dist)
        self.users[dist] = user
        self.files[(dist, "/etc/wsl.conf")] = wi.wsl_conf(user)
        self.files[(dist, wi.MARKER_PATH)] = wi.marker(dist, role)
        if role == wi.RUNNER:
            self.podman.add(dist)


def make(world: World, *, hashes: dict[str, str] | None = None) -> FakeHost:
    return FakeHost(
        responders=[world.responder],
        hashes={IMAGE_FILE: SHA} if hashes is None else hashes,
    )


def run_install(
    host: FakeHost,
    *,
    apply: bool = False,
    image_file: str | None = IMAGE_FILE,
    typed: str | None = CONFIRM,
    windows: WindowsHost = HOST,
    instances_dir: str = DIR,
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
    )
    return code, lines, asked


EXPECTED_STEPS = [
    ("wsl.exe", "--import", AGENT_D, DIR + "\\" + AGENT_D, IMAGE_FILE, "--version", "2"),
    (
        "wsl.exe",
        "-d",
        AGENT_D,
        "-u",
        "root",
        "--exec",
        "useradd",
        "--create-home",
        "--user-group",
        "--shell",
        "/bin/sh",
        AGENT_U,
    ),
    ("wsl.exe", "-d", AGENT_D, "-u", "root", "--exec", "tee", "/etc/wsl.conf"),
    ("wsl.exe", "-d", AGENT_D, "-u", "root", "--exec", "tee", wi.MARKER_PATH),
    ("wsl.exe", "--terminate", AGENT_D),
    ("wsl.exe", "--import", RUNNER_D, DIR + "\\" + RUNNER_D, IMAGE_FILE, "--version", "2"),
    (
        "wsl.exe",
        "-d",
        RUNNER_D,
        "-u",
        "root",
        "--exec",
        "useradd",
        "--create-home",
        "--user-group",
        "--shell",
        "/bin/sh",
        RUNNER_U,
    ),
    (
        "wsl.exe",
        "-d",
        RUNNER_D,
        "-u",
        "root",
        "--exec",
        "env",
        "DEBIAN_FRONTEND=noninteractive",
        "apt-get",
        "update",
    ),
    (
        "wsl.exe",
        "-d",
        RUNNER_D,
        "-u",
        "root",
        "--exec",
        "env",
        "DEBIAN_FRONTEND=noninteractive",
        "apt-get",
        "install",
        "--yes",
        "--no-install-recommends",
        "podman",
        "uidmap",
    ),
    (
        "wsl.exe",
        "-d",
        RUNNER_D,
        "-u",
        "root",
        "--exec",
        "usermod",
        "--add-subuids",
        wi.SUBID_RANGE,
        "--add-subgids",
        wi.SUBID_RANGE,
        RUNNER_U,
    ),
    ("wsl.exe", "-d", RUNNER_D, "-u", "root", "--exec", "tee", "/etc/wsl.conf"),
    ("wsl.exe", "-d", RUNNER_D, "-u", "root", "--exec", "tee", wi.MARKER_PATH),
    ("wsl.exe", "--terminate", RUNNER_D),
]


# --- the written files -----------------------------------------------------------------------


def test_written_wsl_conf_passes_the_real_doctor_parser() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.made_by_kit(RUNNER_D, RUNNER_U, wi.RUNNER)
    host = make(world)
    checks = doctor(HOST, lambda argv: host.run(list(argv)))
    status = {c.name: c.status for c in checks}
    assert status["agent_automount_off"] == "ok"
    assert status["agent_interop_off"] == "ok"
    assert all(s == "ok" for s in status.values()), status


def test_wsl_conf_content() -> None:
    text = wi.wsl_conf("alice").decode("ascii")
    assert "[automount]\nenabled = false\n" in text
    assert "[interop]\nenabled = false\nappendWindowsPath = false\n" in text
    assert "[user]\ndefault = alice\n" in text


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
    runs = [line for line in lines if line.startswith("  run: ")]
    assert runs == ["  run: " + wi.display(list(step)) for step in EXPECTED_STEPS]
    assert "  writes /etc/wsl.conf in lab-agents:" in lines
    assert "    | default = alice" in lines
    assert "    | role=runner" in lines
    assert lines[-1].startswith("last: doctor")
    assert any("only if this exits" in line and "/etc/subuid" in line for line in lines)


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
    code, lines, _ = run_install(host, windows=replace(HOST, image=None))
    assert code == 1
    assert "no image is pinned" in lines[-1]
    assert host.changing_calls() == []


def test_mismatching_image_is_refused() -> None:
    host = make(World(), hashes={IMAGE_FILE: "cd" * 32})
    code, lines, _ = run_install(host, apply=True)
    assert code == 1 and "pinned SHA-256" in lines[-1]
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
    assert f"remove:   wsl.exe --unregister {AGENT_D}" in lines


def test_existing_instance_with_wrong_marker_is_refused() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.files[(AGENT_D, wi.MARKER_PATH)] = wi.marker(AGENT_D, wi.RUNNER)
    host = make(world)
    code, _, _ = run_install(host, apply=True)
    assert code == 1 and host.changing_calls() == []


def test_existing_kit_instance_that_is_not_intact_is_refused() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.files[(AGENT_D, "/etc/wsl.conf")] = b"[automount]\nenabled = true\n"
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 1 and "not intact" in lines[-1]
    assert host.changing_calls() == []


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


def test_apply_runs_the_plan_in_order_then_doctor() -> None:
    world = World()
    host = make(world)
    code, lines, asked = run_install(host, apply=True)
    assert code == 0, lines
    assert len(asked) == 1 and CONFIRM in asked[0]
    assert host.changing_calls() == EXPECTED_STEPS
    assert world.files[(AGENT_D, "/etc/wsl.conf")] == wi.wsl_conf(AGENT_U)
    assert world.files[(RUNNER_D, "/etc/wsl.conf")] == wi.wsl_conf(RUNNER_U)
    assert world.podman == {RUNNER_D}  # podman in the runner instance only
    assert lines[-1].startswith("install: done")
    for name in CHECK_NAMES:
        assert f"ok      {name}" in lines


def test_apply_skips_subids_the_image_already_gave() -> None:
    world = World(subuid_present=True)
    host = make(world)
    code, lines, _ = run_install(host, apply=True)
    assert code == 0
    assert not any("usermod" in argv for argv in host.changing_calls())
    assert any(line.startswith("skipped: step 10") for line in lines)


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
    assert host.changing_calls() == [*EXPECTED_STEPS[:7], EXPECTED_STEPS[7]]
    assert any("nothing was removed" in line for line in lines)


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


def test_apply_on_an_intact_install_changes_nothing_and_asks_nothing() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.made_by_kit(RUNNER_D, RUNNER_U, wi.RUNNER)
    host = make(world, hashes={})
    code, lines, asked = run_install(host, apply=True, image_file=None)
    assert code == 0, lines
    assert asked == [] and host.changing_calls() == []


def test_apply_with_one_intact_instance_creates_only_the_other() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    host = make(world)
    code, _, _ = run_install(host, apply=True)
    assert code == 0
    assert host.changing_calls() == EXPECTED_STEPS[5:]


def test_apply_reports_a_failing_doctor() -> None:
    world = World()

    def no_podman(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return fail(1) if "podman" in argv and "info" in argv else None

    host = FakeHost(responders=[no_podman, world.responder], hashes={IMAGE_FILE: SHA})
    code, lines, _ = run_install(host, apply=True)
    assert code == 1
    assert "wrong   runner_podman_rootless" in lines


def test_commands_are_lists_and_no_shell_is_used() -> None:
    host = make(World())
    run_install(host, apply=True)
    for argv, _ in host.calls:
        assert argv[0] == "wsl.exe"
        if argv[1] == "-d":
            # Inside an instance: always --exec, so no shell of the instance reads the line.
            assert argv[3] == "-u" and argv[5] == "--exec", argv
            assert "--" not in argv[:6]
        shells = {"sh", "bash", "cmd", "cmd.exe", "powershell.exe"} & set(argv)
        if shells:
            # The one shell is doctor's fixed sudo probe, a text of the kit.
            assert argv[6:] == ("sh", "-c", SUDO_PROBE), argv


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
    assert f"remove:   wsl.exe --unregister {AGENT_D}" in lines
    assert f"remove:   wsl.exe --unregister {RUNNER_D}" in lines
    assert lines[-1].startswith("failed: step 8")


def test_failed_doctor_explains_removal() -> None:
    world = World()

    def no_podman(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return fail(1) if "podman" in argv and "info" in argv else None

    host = FakeHost(responders=[no_podman, world.responder], hashes={IMAGE_FILE: SHA})
    code, lines, _ = run_install(host, apply=True)
    assert code == 1
    assert f"remove:   wsl.exe --unregister {RUNNER_D}" in lines


def test_not_intact_instance_explains_removal() -> None:
    world = World()
    world.made_by_kit(AGENT_D, AGENT_U, wi.AGENT)
    world.files[(AGENT_D, "/etc/wsl.conf")] = b"[automount]\nenabled = true\n"
    code, lines, _ = run_install(make(world))
    assert code == 1
    assert f"remove:   wsl.exe --unregister {AGENT_D}" in lines
    assert not any(RUNNER_D in line for line in lines if line.startswith("remove:"))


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
    windows = replace(HOST, image=replace(IMAGE, url="https://images.example.org/%USERNAME%/a"))
    code, lines, _ = run_install(make(World()), image_file=None, windows=windows)
    assert code == 1
    assert not any("curl.exe" in line for line in lines)
