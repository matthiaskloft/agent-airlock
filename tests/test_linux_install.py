"""The Linux half of install (`provision`) and the runner host's doctor, on a simulated host."""

from __future__ import annotations

import hashlib
from dataclasses import replace

import pytest
from fakehost import FakeHost, fail
from linuxworld import CallerLinux, LinuxWorld, LocalLinux, unwrapped

from agent_airlock import zone
from agent_airlock.config import RunSettings
from agent_airlock.hosts import linux
from agent_airlock.hosts import linux_install as li
from agent_airlock.hosts.plan import InstallRefusedError
from agent_airlock.hosts.windows import CommandResult

USER = "bob"
WHEEL = "agent_airlock-0.0.0-py3-none-any.whl"
WHEEL_DATA = b"invented wheel bytes"
WHEEL_SHA = hashlib.sha256(WHEEL_DATA).hexdigest()
OWNER = b"# invented owner settings\n"  # installed byte for byte; read by the caller
SIZE = 64 * 1024 * 1024
ENTRIES = 1000
PINS = f'[kit.lab]\nwheel = "{WHEEL}"\nsha256 = "{WHEEL_SHA}"\n'.encode()
SETTINGS = li.Settings(SIZE, ENTRIES, WHEEL, WHEEL_SHA, WHEEL_DATA, OWNER, PINS)
TARGET = linux.local_target(USER, is_root=False)


def make(world: LinuxWorld) -> FakeHost:
    return FakeHost(responders=[LocalLinux(world).responder])


def provision(
    host: FakeHost,
    *,
    apply: bool = False,
    typed: str | None = USER,
    settings: li.Settings = SETTINGS,
) -> tuple[int, list[str], list[str]]:
    lines: list[str] = []
    asked: list[str] = []

    def ask(prompt: str) -> str:
        asked.append(prompt)
        if typed is None:
            raise EOFError
        return typed

    code = li.provision(TARGET, host, settings, lines.append, ask, apply=apply)
    return code, lines, asked


def written(host: FakeHost) -> list[str]:
    commands = (unwrapped(argv[2:])[1] for argv, _ in host.calls)
    return [c[1].removeprefix("of=") for c in commands if c[0] == "dd"]


# --- the written files -----------------------------------------------------------------------


def test_output_unit_caps_size_and_entries() -> None:
    text = linux.output_unit(8192, 50, 1001, 1002).decode()
    assert "What=tmpfs\n" in text and f"Where={linux.OUTPUT_AREA}\n" in text
    options = "size=8192,nr_inodes=50,mode=0700,uid=1001,gid=1002,nosuid,nodev,noexec"
    assert f"Options={options}\n" in text


@pytest.mark.parametrize(
    ("size", "page", "expected"), [(65536, 4096, 65536), (5000, 4096, 4096), (4095, 4096, 0)]
)
def test_tmpfs_size_is_rounded_down_to_pages(size: int, page: int, expected: int) -> None:
    assert linux.page_capped(size, page) == expected


def test_launcher_runs_the_kit_and_fixes_no_settings() -> None:
    text = linux.launcher().decode()
    assert text.startswith("#!/bin/sh\n")
    assert f'{linux.VENV}/bin/airlock "$@"\n' in text
    # A clean environment: only the search path, HOME, LANG and the runtime folder.
    assert "exec /usr/bin/env -i PATH=" in text
    assert 'XDG_RUNTIME_DIR="/run/user/$uid"' in text and 'HOME="$home"' in text
    assert text.count("exec ") == 1


def test_delegation_drop_in() -> None:
    assert b"[Service]\nDelegate=cpu memory pids\n" in linux.delegate_conf()


@pytest.mark.parametrize(
    ("out", "expected"),
    [
        (b"podman version 4.9.3\n", True),
        (b"podman version 4.3.0\n", True),
        (b"podman version 4.2.1\n", False),
        (b"podman version 3.4.4\n", False),
        (b"podman version 5.0.0-dev\n", True),
        (b"podman 4.9.3\n", False),
        (b"\xff", False),
    ],
)
def test_podman_version_gate(out: bytes, expected: bool) -> None:
    assert linux.podman_new_enough(out) is expected


@pytest.mark.parametrize(
    ("size", "entries", "expected"),
    [("64m", 1000, (64 * 1024 * 1024, 1000)), ("1k", 1, (1024, 1)), ("2g", 5, (2 * 1024**3, 5))],
)
def test_run_limits(size: str, entries: int, expected: tuple[int, int]) -> None:
    run = RunSettings(("true",), ("run",), ("a",), "256m", 64, "1", 60, size, entries, "64k")
    assert li.run_limits(run) == expected


# --- the dry run -----------------------------------------------------------------------------


def test_dry_run_changes_nothing_and_shows_both_phases() -> None:
    host = make(LinuxWorld())
    code, lines, asked = provision(host)
    assert code == 0, lines
    assert asked == [] and host.changing_calls() == []
    assert any("useradd" in line for line in lines)
    assert any("uid=<uid>,gid=<gid>" in line for line in lines)  # the user does not exist yet
    assert any(f"writes {linux.WHEEL_DIR}/{WHEEL}: {len(WHEEL_DATA)} bytes" in x for x in lines)
    assert lines[-1].startswith("last: doctor")


def test_dry_run_without_wheel_says_how_to_pass_it() -> None:
    host = make(LinuxWorld())
    code, lines, _ = provision(host, settings=replace(SETTINGS, wheel_data=None))
    assert code == 0
    assert any(line.startswith("manual: pass --wheel") for line in lines)


# --- refusals before any change --------------------------------------------------------------


@pytest.mark.parametrize(
    ("world", "words"),
    [
        (LinuxWorld(systemd=False), "systemd is not the init system"),
        (LinuxWorld(cgroup2=False), "cgroup v2"),
        (LinuxWorld(apt=False), "Debian-family"),
    ],
)
def test_host_that_cannot_be_provisioned_is_refused(world: LinuxWorld, words: str) -> None:
    host = make(world)
    code, lines, asked = provision(host, apply=True)
    assert code == 1 and words in lines[-1]
    assert asked == [] and host.changing_calls() == []


@pytest.mark.parametrize(
    "path",
    [linux.DELEGATE_PATH, linux.OUTPUT_UNIT_PATH, linux.OWNER_PATH, linux.LAUNCHER],
)
def test_existing_file_with_other_content_is_refused(path: str) -> None:
    world = LinuxWorld(users={USER: 1000})
    world.files[path] = b"something else\n"
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 1 and "nothing is overwritten" in lines[-1]
    assert host.changing_calls() == []


@pytest.mark.parametrize(
    "folder", ["/", "/etc", "/opt", "/usr/local/bin", "/etc/systemd/system", "/srv", "/var/lib"]
)
@pytest.mark.parametrize("apply", [False, True])
def test_a_folder_others_may_write_to_is_refused_before_any_change(
    folder: str, apply: bool
) -> None:
    world = LinuxWorld(users={USER: 1000})
    world.dirs.add(folder)
    world.meta[folder] = ("root", 0o777)
    host = make(world)
    code, lines, asked = provision(host, apply=apply)
    assert code == 1 and f"{folder} is not a folder of root's" in lines[-1]
    assert '"A folder is refused"' in lines[-1]
    assert asked == [] and host.changing_calls() == []


def test_doctor_names_a_folder_others_may_write_to() -> None:
    world, host = provisioned()
    assert statuses(host)["install_files_owned"] == "ok"
    assert provision(host, apply=True)[0] == 0  # a correct host passes a repeated provision
    world.meta["/usr/local/bin"] = ("root", 0o775)
    checks = linux.doctor(TARGET, lambda argv: host.run(list(argv)), EXPECTED)
    found = {c.name: c for c in checks}["install_files_owned"]
    assert found.status == "wrong" and found.found[0].startswith("/usr/local/bin is not")


def test_a_different_installed_kit_is_refused() -> None:
    world = LinuxWorld(users={USER: 1000})
    world.files[linux.KIT_PIN_PATH] = linux.kit_pin(WHEEL, "cd" * 32)
    host = make(world)
    code, _, _ = provision(host, apply=True)
    assert code == 1 and host.changing_calls() == []


def test_root_under_another_name_is_refused() -> None:
    world = LinuxWorld(users={USER: 0})
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 1 and "root" in lines[-1]


@pytest.mark.parametrize(
    ("settings", "words"),
    [
        (replace(SETTINGS, wheel_data=b"other bytes"), f"not the pinned {WHEEL_SHA}"),
        (replace(SETTINGS, wheel="../x.whl"), "wheel name"),
        (replace(SETTINGS, wheel_sha256="AB" * 32), "SHA-256 is not valid"),
        (replace(SETTINGS, output_size=1024), "below one page"),
        (replace(SETTINGS, output_entries=0), "output_entries"),
    ],
)
def test_bad_settings_are_refused(settings: li.Settings, words: str) -> None:
    host = make(LinuxWorld(users={USER: 1000}))
    code, lines, _ = provision(host, apply=True, settings=settings)
    assert code == 1 and words in lines[-1]
    assert host.changing_calls() == []


def test_bad_user_name_is_refused() -> None:
    lines: list[str] = []
    target = linux.local_target("root", is_root=False)
    code = li.provision(target, make(LinuxWorld()), SETTINGS, lines.append, input, apply=False)
    assert code == 1


# --- applying --------------------------------------------------------------------------------


def test_apply_provisions_and_doctor_finds_everything_ok() -> None:
    world = LinuxWorld()
    host = make(world)
    code, lines, asked = provision(host, apply=True)
    assert code == 0, lines
    assert len(asked) == 1 and USER in asked[0]
    uid = world.users[USER]
    assert world.files[linux.OUTPUT_UNIT_PATH] == linux.output_unit(SIZE, ENTRIES, uid, uid)
    assert world.files[f"{linux.WHEEL_DIR}/{WHEEL}"] == WHEEL_DATA
    assert world.files[linux.OWNER_PATH] == OWNER
    assert world.subuid == {USER: (131072, 65536)} == world.subgid  # after the floor, aligned
    assert written(host)[-1] == linux.KIT_PIN_PATH  # the pin is written last
    for name in linux.CHECK_NAMES:
        assert f"ok      {name}" in lines
    assert lines[-1].startswith("provision: done")


def test_apply_again_overwrites_nothing() -> None:
    world = LinuxWorld()
    host = make(world)
    assert provision(host, apply=True)[0] == 0
    host.calls.clear()
    code, lines, _ = provision(host, apply=True)
    assert code == 0, lines
    assert written(host) == []
    assert not any("useradd" in argv or "venv" in argv for argv, _ in host.calls)


def test_existing_user_and_subids_are_kept() -> None:
    own = {USER: (200000, 65536)}
    world = LinuxWorld(users={USER: 1500}, subuid=dict(own), subgid=dict(own))
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 0, lines
    assert not any("useradd" in argv or "usermod" in argv for argv in host.changing_calls())
    assert b"uid=1500,gid=1500" in world.files[linux.OUTPUT_UNIT_PATH]


def test_a_range_kept_under_the_numeric_uid_is_not_added_to() -> None:
    """usermod --add-subuids adds a range: a table that already holds the user's, recorded by
    uid, must get no step (Codex review)."""
    world = LinuxWorld(users={USER: 1500}, subuid={"1500": (200000, 65536)}, subgid={})
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 0, lines
    assert world.subuid == {"1500": (200000, 65536)}  # untouched, no second range
    assert USER in world.subgid
    assert statuses(host)["subids"] == "ok"


@pytest.mark.parametrize(
    ("target", "found"),
    [
        ("/usr/bin/python3", False),  # the system's Python, as venv makes it
        ("python", False),  # inside the kit
        ("/tmp/elsewhere/airlock.py", True),  # absolute outside /usr
        ("../../../tmp/x", True),  # climbs out
        ("/usr/../tmp/x", True),
    ],
)
def test_a_kit_link_that_may_lead_out_is_loose(target: str, found: bool) -> None:
    """find never follows links: a root-owned link into a folder the runner may write would
    pass an owner and mode check (Codex review). Such links are reported instead."""
    world, host = provisioned()
    world.links[f"{linux.VENV}/bin/python3"] = target
    assert (statuses(host)["kit_installed"] == "wrong") is found


@pytest.mark.parametrize("typed", ["", "root", "alice", None])
def test_apply_needs_the_typed_user_name(typed: str | None) -> None:
    host = make(LinuxWorld())
    code, lines, asked = provision(host, apply=True, typed=typed)
    assert code == 1 and "confirmation" in lines[-1]
    assert len(asked) == 1 and host.changing_calls() == []


def test_apply_needs_the_wheel() -> None:
    host = make(LinuxWorld())
    code, lines, asked = provision(host, apply=True, settings=replace(SETTINGS, wheel_data=None))
    assert code == 1 and "--wheel" in lines[-1]
    assert asked == [] and host.changing_calls() == []


def test_too_old_podman_stops_after_apt() -> None:
    world = LinuxWorld(podman_after_apt=b"podman version 3.4.4\n")
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 1 and "podman 4.3 or newer" in lines[-1]
    assert linux.DELEGATE_PATH not in world.files
    assert any("was removed." in line for line in lines)


def test_a_file_that_appears_after_the_plan_is_not_overwritten() -> None:
    world = LinuxWorld()

    def race(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if f"of={linux.DELEGATE_PATH}" in argv:
            world.files[linux.DELEGATE_PATH] = b"written by someone else\n"
        return None

    host = FakeHost(responders=[race, LocalLinux(world).responder])
    code, lines, _ = provision(host, apply=True)
    assert code == 2 and "exit code 1" in lines[-1]
    assert world.files[linux.DELEGATE_PATH] == b"written by someone else\n"


def test_a_free_subid_range_is_taken_after_every_other() -> None:
    taken = {"runner": (100000, 65536), "carol": (300000, 70000)}
    world = LinuxWorld(subuid=dict(taken), subgid={"runner": (100000, 65536)})
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 0, lines
    assert world.subuid[USER] == world.subgid[USER] == (393216, 65536)  # after 370000, aligned


@pytest.mark.parametrize(
    "table",
    [
        {USER: (100000, 65536), "runner": (100000, 65536)},  # shared with another user
        {USER: (100000, 65536), "runner": (150000, 65536)},  # partly shared
        {USER: (100000, 1000)},  # too few ids
    ],
)
def test_an_existing_bad_subid_range_is_refused(table: dict[str, tuple[int, int]]) -> None:
    world = LinuxWorld(users={USER: 1000}, subuid=dict(table), subgid=dict(table))
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 1 and "sub-ids" in lines[-1]
    assert host.changing_calls() == []


def test_doctor_finds_shared_subids_wrong() -> None:
    world, host = provisioned()
    world.subgid["carol"] = world.subgid[USER]
    assert statuses(host)["subids"] == "wrong"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"bob:100000:65536\n", [("bob", 100000, 65536)]),
        (b"1000:5:10\n\n", [("1000", 5, 10)]),
        (b"bob:100000\n", None),
        (b"bob:1:0\n", None),
        (b" bob:1:2\n", None),
        (b"\xff", None),
    ],
)
def test_parse_subids(data: bytes, expected: object) -> None:
    assert linux.parse_subids(data) == expected


@pytest.mark.parametrize("probe", [2, 127])
def test_subid_probe_that_cannot_answer_stops(probe: int) -> None:
    host = make(LinuxWorld(grep_code=probe))
    code, lines, _ = provision(host, apply=True)
    assert code == 2 and "could not be checked" in lines[-1]
    assert not any("usermod" in argv for argv in host.changing_calls())


def test_no_shell_is_used() -> None:
    host = make(LinuxWorld())
    provision(host, apply=True)
    for argv, _ in host.calls:
        command = unwrapped(argv[2:])[1]  # the umask's wrapper is python, not a shell
        assert not {"sh", "bash", "-c"} & set(command), argv


# --- the runner host's doctor ----------------------------------------------------------------

EXPECTED = SETTINGS.expected()


def provisioned(**world_options: bool) -> tuple[LinuxWorld, FakeHost]:
    world = LinuxWorld(**world_options)
    host = make(world)
    assert provision(host, apply=True)[0] == 0
    return world, host


def test_doctor_as_another_user_without_sudo_for_reading() -> None:
    """`airlock doctor` by the owner: the caller reads as itself and lists the output area
    (mode 0700) as the runner user, never as root."""
    world, _ = provisioned()
    host = FakeHost(responders=[CallerLinux(world).responder])
    target = linux.caller_target(USER, "owner", is_root=False)
    checks = linux.doctor(target, lambda argv: host.run(list(argv)), EXPECTED)
    assert {c.name: c.status for c in checks} == dict.fromkeys(linux.CHECK_NAMES, "ok")


def statuses(host: FakeHost, expected: linux.Expected = EXPECTED) -> dict[str, str]:
    checks = linux.doctor(TARGET, lambda argv: host.run(list(argv)), expected)
    assert tuple(c.name for c in checks) == linux.CHECK_NAMES
    return {c.name: c.status for c in checks}


def test_doctor_on_an_empty_host() -> None:
    found = statuses(make(LinuxWorld()))
    assert found["systemd_running"] == "ok"
    assert all(s != "ok" for n, s in found.items() if n != "systemd_running"), found


def test_doctor_finds_a_larger_output_area_wrong() -> None:
    _, host = provisioned()
    found = statuses(host, replace(EXPECTED, output_size=SIZE - 4096))
    assert found["output_area"] == "wrong"


def test_doctor_finds_more_entries_wrong() -> None:
    _, host = provisioned()
    assert statuses(host, replace(EXPECTED, output_entries=ENTRIES - 1))["output_area"] == "wrong"


def test_doctor_finds_a_changed_launcher_wrong() -> None:
    world, host = provisioned()
    world.files[linux.LAUNCHER] += b"echo extra\n"
    assert statuses(host)["kit_installed"] == "wrong"


def test_doctor_finds_a_changed_wheel_wrong() -> None:
    world, host = provisioned()
    world.files[f"{linux.WHEEL_DIR}/{WHEEL}"] = b"replaced"
    assert statuses(host)["kit_installed"] == "wrong"


def test_doctor_finds_missing_delegation() -> None:
    world, host = provisioned()
    del world.files[linux.DELEGATE_PATH]
    found = statuses(host)
    assert found["cgroup_delegated"] == "wrong" and found["podman_rootless"] == "wrong"


def test_doctor_needs_the_systemd_cgroup_manager() -> None:
    world, host = provisioned()
    del world.files[f"{linux.LINGER_DIR}/{USER}"]  # no user manager: podman uses cgroupfs
    assert statuses(host)["podman_rootless"] == "wrong"


def test_doctor_finds_a_kit_file_others_can_write_wrong() -> None:
    world, host = provisioned()
    world.loose.add(f"{linux.VENV}/bin/airlock")
    assert statuses(host)["kit_installed"] == "wrong"


def test_install_takes_write_access_from_others_whatever_the_umask() -> None:
    world, host = provisioned(loose_umask=True)
    assert world.loose == set()
    assert statuses(host)["kit_installed"] == "ok"


def test_nothing_is_ever_writable_by_others_whatever_the_umask() -> None:
    """Not even between being made and having its mode set."""
    world, host = provisioned(loose_umask=True)
    assert world.ever_writable == set() and world.loose == set()
    assert world.pip_folder == ("root", 0o700)  # closed to others while root fills it
    assert world.meta[linux.VENV] == ("root", 0o755)
    assert statuses(host)["install_files_owned"] == "ok"


def test_a_kit_file_others_can_write_stops_install_before_the_kit_is_recorded() -> None:
    world = LinuxWorld(pip_leaves_loose=True)
    original = world.command

    def keep_loose(user: str, cmd: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if cmd[:3] == ("chmod", "-R", "go-w"):
            return CommandResult(0, b"", b"")  # as if the file could not be tightened
        return original(user, cmd, stdin)

    world.command = keep_loose  # type: ignore[method-assign]
    code, lines, _ = provision(make(world), apply=True)
    assert code != 0 and any("no file of the kit can be written" in line for line in lines)
    assert linux.KIT_PIN_PATH not in world.files


def test_a_half_built_environment_is_made_anew() -> None:
    world = LinuxWorld()
    world.dirs |= {linux.KIT_DIR, linux.VENV}
    left = f"{linux.VENV}/left-behind.py"
    world.files[left] = b"of a run that stopped"
    code, _, _ = provision(make(world), apply=True)
    assert code == 0 and left not in world.files


def test_every_file_written_gets_owner_and_mode_set_explicitly() -> None:
    """The mode dd creates a file with is never relied on (review finding)."""
    world = LinuxWorld(loose_umask=True)
    host = make(world)
    assert provision(host, apply=True)[0] == 0
    changes = [unwrapped(argv[2:])[1] for argv in host.changing_calls()]  # without sudo -n
    for i, argv in enumerate(changes):
        if argv[0] != "dd":
            continue
        path = argv[1].removeprefix("of=")
        later = changes[i + 1 :]
        assert ("chown", "root:root", path) in later, path
        assert any(c[0] == "chmod" and c[-1] == path for c in later), path
    assert statuses(host)["install_files_owned"] == "ok"
    for path, _kind, mode in linux.owned_files(WHEEL):
        owner = USER if path in linux.USER_DIRS else "root"
        assert world.meta[path] == (owner, int(mode, 8)), path


@pytest.mark.parametrize(
    ("path", "meta"),
    [
        (linux.DELEGATE_PATH, ("root", 0o666)),  # a world-writable systemd drop-in
        (linux.OUTPUT_UNIT_PATH, ("root", 0o664)),
        (linux.LAUNCHER, ("root", 0o775)),
        (linux.LEDGER_DIR, ("root", 0o700)),  # not the runner user's
        (linux.SHAPES_DIR, ("root", 0o700)),
        (linux.SHAPES_DIR, (USER, 0o755)),
        (zone.PROJECTS_DIR, (USER, 0o755)),
        (zone.APPROVED_DIR, ("root", 0o700)),
        (zone.CODE_DIR, (USER, 0o755)),
        (zone.CODE_DIR, ("root", 0o700)),
        (zone.DATA_DIR, (USER, 0o755)),
        (zone.DATA_DIR, ("root", 0o700)),
        (linux.OWNER_PATH, (USER, 0o644)),  # the owner's settings, writable by the runner user
        (linux.OWNER_PATH, ("root", 0o664)),
        (linux.KIT_DIR, ("root", 0o777)),
    ],
)
def test_doctor_checks_owner_and_mode_of_everything_install_creates(
    path: str, meta: tuple[str, int]
) -> None:
    world, host = provisioned()
    world.meta[path] = meta
    assert statuses(host)["install_files_owned"] == "wrong"


def test_a_rerun_with_the_packages_installed_runs_no_apt() -> None:
    _world, host = provisioned()
    before = len(host.changing_calls())
    assert provision(host, apply=True)[0] == 0
    again = host.changing_calls()[before:]
    assert not any("apt-get" in argv for argv in again), again


def test_provision_refuses_before_any_change_when_the_user_does_not_exist_yet() -> None:
    """A foreign launcher is found in the dry run and before --apply changes anything, even
    though phase B cannot be planned with the user's uid yet (review finding)."""
    world = LinuxWorld()
    world.files[linux.LAUNCHER] = b"#!/bin/sh\necho someone else's\n"
    host = make(world)
    code, out, _ = provision(host)
    assert code == 1 and "exists with other content" in "\n".join(out)
    code, out, _ = provision(host, apply=True)
    assert code == 1 and host.changing_calls() == []


def test_a_unit_without_its_user_is_refused_before_any_change() -> None:
    world = LinuxWorld()
    world.files[linux.OUTPUT_UNIT_PATH] = b"[Mount]\n"
    host = make(world)
    code, out, _ = provision(host, apply=True)
    assert code == 1 and "although" in "\n".join(out)
    assert host.changing_calls() == []


def test_an_installed_kit_with_a_loose_file_is_refused_not_repaired() -> None:
    world, host = provisioned()
    world.loose.add(f"{linux.VENV}/bin/airlock")
    before = host.changing_calls()
    code, out, _ = provision(host, apply=True)
    assert code == 1 and "cannot be trusted" in "\n".join(out)
    assert host.changing_calls() == before and world.loose  # nothing changed


def test_doctor_finds_an_unmounted_output_area_missing() -> None:
    world, host = provisioned()
    world.mounted = False
    assert statuses(host)["output_area"] == "missing"


def test_doctor_without_answers_is_never_ok() -> None:
    host = FakeHost(responders=[lambda argv, _: fail(127)])
    found = statuses(host)
    assert all(s != "ok" for s in found.values()), found


def test_check_settings_accepts_a_dry_run_without_data() -> None:
    li.check_settings(replace(SETTINGS, wheel_data=None))
    with pytest.raises(InstallRefusedError):
        li.check_settings(replace(SETTINGS, wheel="agent_airlock.whl"))


def test_a_failed_step_shows_the_end_of_its_error_output_as_plain_text() -> None:
    from agent_airlock.hosts.plan import ERROR_LINES, ERROR_WIDTH, error_tail

    lines = [f"line {n}".encode() for n in range(30)]
    tail = error_tail(b"\n".join([*lines, b"", b"useradd: cannot lock /etc/passwd\xff\x1b[0m"]))
    assert len(tail) == ERROR_LINES
    assert tail[-1] == "useradd: cannot lock /etc/passwd??[0m"
    assert error_tail(b"x" * 1000) == ["x" * ERROR_WIDTH]
    assert error_tail(b"") == []


def test_a_loose_kit_folder_without_the_pin_is_refused_before_its_python_runs() -> None:
    """Codex, round 9: an install stopped before the pin left /opt/airlock; provisioning
    would run its Python as root, so it is checked for loose files first."""
    world, host = provisioned()
    del world.files[linux.KIT_PIN_PATH]
    world.loose.add(f"{linux.VENV}/bin/python")
    before, start = host.changing_calls(), len(host.calls)
    code, out, _ = provision(host, apply=True)
    assert code == 1 and "cannot be trusted" in "\n".join(out)
    assert host.changing_calls() == before
    assert not any("pip" in c for c, _ in host.calls[start:])


def test_a_kit_without_its_entry_point_is_wrong_and_refused() -> None:
    """Codex, round 9: the pin alone does not make a kit installed; the launcher's entry point
    must be there. doctor finds it wrong; provision refuses rather than repair in place."""
    world, host = provisioned()
    del world.files[linux.KIT_ENTRY]
    assert statuses(host)["kit_installed"] == "wrong"
    before = host.changing_calls()
    code, out, _ = provision(host, apply=True)
    assert code == 1 and "incomplete" in "\n".join(out)
    assert host.changing_calls() == before


def test_a_plain_linux_machine_keeps_its_set_uid_programs() -> None:
    """Stripping is for the kit's own WSL instance: a person's machine needs its sudo."""
    world = LinuxWorld(setid_left=True)
    host = make(world)
    assert provision(host, apply=True)[0] == 0
    assert world.setid_left
    assert not any("strip" in argv for argv, _ in host.calls)


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (b"git version 2.32.0\n", "ok"),
        (b"git version 2.43.0\n", "ok"),
        (b"git version 2.31.9\n", "wrong"),
        (b"something else\n", "wrong"),
        (None, "missing"),
    ],
)
def test_doctor_reports_the_runner_hosts_git(answer: bytes | None, status: str) -> None:
    world, host = provisioned()
    world.git = answer
    assert statuses(host)["git_version"] == status


def test_too_old_git_stops_after_apt() -> None:
    world = LinuxWorld(git_after_apt=b"git version 2.30.2\n")
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 1 and "git 2.32 or newer" in lines[-1]
    assert linux.DELEGATE_PATH not in world.files


def test_a_host_provisioned_without_git_gets_it_and_the_code_folder_on_the_next_run() -> None:
    world, host = provisioned()
    world.git = None
    world.absent = {"git"}
    world.dirs.remove(zone.CODE_DIR)
    world.dirs.remove(zone.DATA_DIR)
    before = len(host.changing_calls())
    code, lines, _ = provision(host, apply=True)
    assert code == 0, lines
    again = host.changing_calls()[before:]
    assert any("apt-get" in argv and "install" in argv and "git" in argv for argv in again)
    assert world.meta[zone.CODE_DIR] == (USER, 0o700)
    assert world.meta[zone.DATA_DIR] == (USER, 0o700)


# --- the folders of the runner user ----------------------------------------------------------

INSIDE = tuple(f for f in linux.USER_DIRS if f != linux.LEDGER_DIR)
ELSEWHERE = "/etc/elsewhere"


def linked(world: LinuxWorld, folder: str) -> None:
    """A link to a folder of root's at the place of `folder`."""
    world.dirs.add(ELSEWHERE)
    world.meta[ELSEWHERE] = ("root", 0o755)
    world.dirs.discard(folder)
    world.meta.pop(folder, None)
    world.links[folder] = ELSEWHERE


def changes_nothing_there(host: FakeHost) -> bool:
    changing = {"install", "mkdir", "chown", "chmod"}
    return not any(changing & set(argv) and ELSEWHERE in argv for argv, _ in host.calls)


@pytest.mark.parametrize("folder", INSIDE)
def test_a_link_in_place_of_a_folder_of_the_runner_user_is_refused(folder: str) -> None:
    world, _ = provisioned()
    linked(world, folder)
    before = dict(world.meta)
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 1 and folder in lines[-1] and "a link is not one" in lines[-1], lines
    assert host.changing_calls() == [] and world.meta == before


@pytest.mark.parametrize("meta", [("root", 0o700), (USER, 0o755)], ids=["owner", "mode"])
def test_a_folder_of_the_runner_user_that_does_not_fit_is_refused(meta: tuple[str, int]) -> None:
    world, _ = provisioned()
    world.meta[zone.SHAPES_DIR] = meta
    code, lines, _ = provision(make(world), apply=True)
    assert code == 1 and zone.SHAPES_DIR in lines[-1], lines
    assert world.meta[zone.SHAPES_DIR] == meta


@pytest.mark.parametrize("command", ["test", "mkdir"])  # before the step, and during it
def test_a_link_that_appears_after_the_plan_is_refused_and_its_target_kept(command: str) -> None:
    world, _ = provisioned()
    world.dirs.discard(zone.CODE_DIR)

    def appears(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if command in argv and USER in argv and argv[-1] == zone.CODE_DIR:
            linked(world, zone.CODE_DIR)
        return LocalLinux(world).responder(argv, stdin)

    host = FakeHost(responders=[appears])
    code, lines, _ = provision(host, apply=True)
    # The step fails, not only doctor at the end: mkdir itself, or the check after it.
    failed = f"check {zone.CODE_DIR}" if command == "test" else "exit code"
    assert code != 0 and failed in lines[-1], lines
    assert changes_nothing_there(host) and world.meta[ELSEWHERE] == ("root", 0o755)


def test_install_again_makes_a_missing_folder_as_its_owner() -> None:
    world, _ = provisioned()
    for folder in INSIDE:
        world.dirs.discard(folder)
        world.meta.pop(folder)
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    assert code == 0, lines
    assert all(world.meta[f] == (USER, 0o700) for f in INSIDE)
    for argv, _ in host.calls:
        if "mkdir" in argv:
            assert argv[:5] == ("sudo", "-n", "-H", "-u", USER)


@pytest.mark.parametrize("what", ["link", "file", "another owner's folder"])
def test_only_a_folder_of_roots_is_removed_as_a_left_environment(what: str) -> None:
    world = LinuxWorld()
    world.dirs.add(linux.KIT_DIR)
    if what == "link":
        world.links[linux.VENV] = "/usr/lib/x"
    elif what == "file":
        world.files[linux.VENV] = b""
    else:
        world.dirs.add(linux.VENV)
        world.meta[linux.VENV] = (USER, 0o755)
    host = make(world)
    code, lines, _ = provision(host, apply=True)
    # Another owner's is refused already as a file of the kit that is not root's alone.
    why = "root's alone" if what == "another owner's folder" else "not a folder of root's"
    assert code == 1 and why in lines[-1], lines
    assert not any("rm" in argv for argv, _ in host.calls)


def test_a_left_environment_is_named_in_the_plan() -> None:
    world = LinuxWorld()
    world.dirs |= {linux.KIT_DIR, linux.VENV}
    code, lines, _ = provision(make(world))
    assert code == 0, lines
    assert any(a.startswith(f"checked: {linux.VENV} is left from") for a in lines)
