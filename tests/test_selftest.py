"""`selftest`: gate and ledger checks for real, container and agent checks against a fake host.

Rule under test: ok needs positive evidence; a probe that could not run is not_run, never ok.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fakehost import FakeHost, fail, ok, u16
from kitlauncher import Launcher, write_config
from linuxworld import LinuxWorld, LocalLinux
from test_linux_install import EXPECTED, provisioned
from test_linux_install import TARGET as PROVISIONED_TARGET
from wslprobe import (
    ADDRESSES_ARGV,
    ENVIRON,
    INTEROP_HANDLER,
    POWERSHELL,
    PROBE_DATA,
    PROBE_PATH,
    PROBE_SHA,
    PROBE_SRC,
    REFUSAL,
    SIGNATURE_ARGV,
    SIGNED,
    STARTED,
    ProbeInstance,
    Room,
    launch_argv,
    windows_side,
    wrapper_out,
)

from agent_airlock import selftest as st
from agent_airlock.config import Config, ExportRules, RunSettings, WindowsHost
from agent_airlock.hosts import agent_room, linux, windows
from agent_airlock.hosts import windows_selftest as ws
from agent_airlock.hosts.windows import SUDO_PROBE, CommandResult
from agent_airlock.hosts.windows_probe import RECORD_PATH

DIGEST = "sha256:" + "1f" * 32
RULES = ExportRules(max_lines=1, estimate_digits=4, n_base=10, count_base=5, count_mask_below=10)
CONFIG = Config(
    name="example",
    export=RULES,
    runs_per_day=0,
    run=RunSettings(
        entry=("Rscript", "analysis.R"),
        steps=("run",),
        code=("analysis.R",),
        memory="256m",
        pids=64,
        cpus="1",
        time_limit=60,
        output_size="64m",
        output_entries=1000,
        log_size="64k",
    ),
    image_digests=(DIGEST,),
    windows=WindowsHost("lab-agents", "lab-runner", "alice", "bob"),
)
SECRET = "plantedabcdefghijklmnopqrstu"
FOLDER = "/tmp/airlock-selftest.Ab12Cd34"
NET_OK = (
    b"Inter-|   Receive\n face |bytes\n    lo: 0 0 0 0\n---airlock---\n"
    b"Iface\tDestination\tGateway\n---airlock---\nrefused\n"
)
PRIV_OK = b"65534\n65534\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\n"
NOT_STARTED = CommandResult(127, b"", b"")
Respond = Callable[[tuple[str, ...], bytes | None], CommandResult | None]


# --- outcomes and exit code ------------------------------------------------------------------


@pytest.fixture(autouse=True)
def lock_held(monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """The run lock needs a runner host; here only whether it is held is noted."""
    held: list[bool] = []

    @contextlib.contextmanager
    def lock() -> Iterator[None]:
        held.append(True)
        try:
            yield
        finally:
            held.pop()

    monkeypatch.setattr(st.runner, "run_lock", lock)
    return held


def test_exit_code() -> None:
    assert st.exit_code([st.ok("a", "")]) == 0
    assert st.exit_code([st.ok("a", ""), st.not_run("b", "")]) == 2
    assert st.exit_code([st.not_run("b", ""), st.failed("c", "")]) == 1
    assert st.exit_code([]) == 2


# --- gate and ledger, for real ---------------------------------------------------------------


def flow(
    tmp_path: Path,
    planted: bytes | None = None,
    kept: tuple[bytes, ...] = (),
    *first: Respond,
) -> tuple[dict[str, str], Launcher]:
    """gate_checks through the simulated installed launcher (the real command line)."""
    path, config = write_config(tmp_path)
    launcher = Launcher(path)
    host = FakeHost(responders=[*first, launcher.responder])
    planted = st.secret_export(SECRET) if planted is None else planted
    results = st.gate_checks(config, host, config.image_digests[0], SECRET, planted, kept)
    return {r.name: r.status for r in results}, launcher


def test_gate_checks_drive_the_owners_commands(tmp_path: Path) -> None:
    statuses, launcher = flow(tmp_path)
    assert statuses == {name: "ok" for name in st.FLOW_NAMES}
    # check (bad), shape, approve, check (good), check (planted), ledger-verify twice
    assert launcher.calls == 7


def test_the_secret_in_what_the_container_printed_fails(tmp_path: Path) -> None:
    statuses, _ = flow(tmp_path, None, (b"debug: " + SECRET.encode() + b"\n",))
    assert statuses["secret_not_in_kit_output"] == "failed"


def test_planted_export_without_the_secret_is_not_run(tmp_path: Path) -> None:
    statuses, _ = flow(tmp_path, st.good_export(RULES))
    assert statuses["secret_not_in_kit_output"] == "not_run"


def test_a_check_that_accepts_everything_fails(tmp_path: Path) -> None:
    def lenient(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if argv[0] == linux.LAUNCHER and argv[3] == "check":
            # 2: the preview the self-test records comes before the approval.
            return ok(b"matches approval 2 (shape x); all rules passed\n")
        return None

    statuses, _ = flow(tmp_path, None, (), lenient)
    assert statuses["gate_refuses_bad_export"] == "failed"
    assert statuses["secret_not_in_kit_output"] == "failed"


def test_a_missing_launcher_is_not_run(tmp_path: Path) -> None:
    def gone(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return NOT_STARTED if argv[0] == linux.LAUNCHER else None

    statuses, _ = flow(tmp_path, None, (), gone)
    assert set(statuses.values()) == {"not_run"}


def test_bad_secret_form_is_not_run(tmp_path: Path) -> None:
    _path, config = write_config(tmp_path)
    results = st.gate_checks(config, FakeHost(), DIGEST, "Not Allowed!", None)
    assert {r.status for r in results} == {"not_run"}


def test_invented_secret_has_the_expected_form() -> None:
    first, second = st.invented_secret(), st.invented_secret()
    assert first != second
    assert st._SECRET.fullmatch(first)


# --- parsing container output ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "status"),
    [
        (NET_OK, "ok"),
        (NET_OK.replace(b"    lo:", b"  eth0: 1\n    lo:"), "failed"),
        (NET_OK.replace(b"Gateway\n", b"Gateway\neth0\t0\t1\n"), "failed"),
        (NET_OK.replace(b"refused", b"connected"), "failed"),
        (NET_OK.replace(b"refused", b"no_tool"), "not_run"),
        (NET_OK.replace(b"refused\n", b""), "not_run"),
        (b"garbage", "not_run"),
        (b"\xff", "not_run"),
        (b"---airlock---\n---airlock---\nrefused\n", "not_run"),
    ],
)
def test_parse_network(raw: bytes, status: str) -> None:
    assert st.parse_network(raw)[0] == status


@pytest.mark.parametrize(
    ("raw", "status"),
    [
        (PRIV_OK, "ok"),
        (PRIV_OK.replace(b"65534\n65534", b"0\n0"), "failed"),
        (PRIV_OK.replace(b"CapEff:\t0000", b"CapEff:\t00a0"), "failed"),
        (PRIV_OK.replace(b"NoNewPrivs:\t1", b"NoNewPrivs:\t0"), "failed"),
        (PRIV_OK.replace(b"CapPrm", b"CapBnd"), "not_run"),
        (PRIV_OK.replace(b"CapEff:\t0000000000000000", b"CapEff:\t"), "not_run"),
        (b"", "not_run"),
    ],
)
def test_parse_privileges(raw: bytes, status: str) -> None:
    assert st.parse_privileges(raw)[0] == status


# --- container checks against a fake runner instance -----------------------------------------

PREFIX = (
    "wsl.exe",
    "-d",
    "lab-runner",
    "-u",
    "bob",
    "--exec",
    "/usr/bin/env",
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
)


class Runner:
    """Answers the commands of the container checks; the prefix is stripped first."""

    def __init__(self, prefix: tuple[str, ...] = PREFIX, **faults: CommandResult) -> None:
        self.prefix = prefix
        self.faults = faults
        self.removed = False

    def __call__(self, argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        assert argv[: len(self.prefix)] == self.prefix
        cmd = argv[len(self.prefix) :]
        if cmd[0] in self.faults:
            return self.faults[cmd[0]]
        if cmd[0] == "mktemp":
            return ok(FOLDER.encode() + b"\n")
        if cmd[0] in ("mkdir", "chmod"):
            return ok()
        if cmd[0] == "tee":
            assert stdin == SECRET.encode() + b"\n"
            return ok()
        if cmd[:2] == ("podman", "run"):
            assert "--network=none" in cmd and "--cap-drop=ALL" in cmd and DIGEST in cmd
            script = cmd[-1]
            if script == st.NETWORK_SCRIPT:
                return self.faults.get("network", ok(NET_OK))
            if script == st.PRIVILEGE_SCRIPT:
                return self.faults.get("privileges", ok(PRIV_OK))
            if script == st.SECRET_SCRIPT:
                return self.faults.get("secret", ok())
        if cmd == ("cat", f"{FOLDER}/out/export.tsv"):
            return self.faults.get("export", ok(st.secret_export(SECRET)))
        if cmd == ("podman", "unshare", "rm", "-rf", "--", FOLDER):
            self.removed = True
            return ok()
        if cmd == ("test", "-e", FOLDER):
            return self.faults.get("gone", fail(1) if self.removed else ok())
        return None


def containers(runner: Runner, digest: str = DIGEST) -> tuple[dict[str, str], bytes | None]:
    results, planted = st.container_checks(
        CONFIG, FakeHost(responders=[runner]), list(PREFIX), digest, SECRET
    )
    return {r.name: r.status for r in results}, planted


def test_container_checks_pass_and_clean_up() -> None:
    runner = Runner()
    statuses, planted = containers(runner)
    assert statuses == {
        "container_no_network": "ok",
        "container_unprivileged": "ok",
        "container_secret_export": "ok",
        "selftest_cleanup": "ok",
    }
    assert planted == st.secret_export(SECRET)
    assert runner.removed


@pytest.mark.parametrize(
    ("fault", "check"),
    [
        ("network", "container_no_network"),
        ("privileges", "container_unprivileged"),
        ("secret", "container_secret_export"),
    ],
)
def test_a_container_that_does_not_start_is_not_run(fault: str, check: str) -> None:
    runner = Runner(**{fault: NOT_STARTED})
    statuses, _ = containers(runner)
    assert statuses[check] == "not_run"
    assert runner.removed


def test_an_export_without_the_secret_is_not_run() -> None:
    # What a shell outside the container would have done: expand the secret to nothing.
    empty = st.HEADER.encode() + b"selftest\tall\tgroup\tcount\t\n"
    statuses, planted = containers(Runner(export=ok(empty)))
    assert statuses["container_secret_export"] == "not_run"
    assert planted is None


def test_an_unreadable_export_is_not_run() -> None:
    statuses, planted = containers(Runner(export=NOT_STARTED))
    assert statuses["container_secret_export"] == "not_run" and planted is None


def test_unapproved_image_is_not_run() -> None:
    runner = Runner()
    statuses, planted = containers(runner, "sha256:" + "2e" * 32)
    assert planted is None
    assert [statuses[n] for n in st.CONTAINER_NAMES] == ["not_run"] * 3
    assert runner.removed


@pytest.mark.parametrize("out", [b"/tmp/other\n", b"/tmp/airlock-selftest.a/../x\n", b""])
def test_odd_temporary_folder_is_not_run(out: bytes) -> None:
    host = FakeHost(responders=[lambda argv, _: ok(out)])
    results, planted = st.container_checks(CONFIG, host, list(PREFIX), DIGEST, SECRET)
    assert planted is None and all(r.status == "not_run" for r in results)
    assert len(host.calls) == 1  # nothing else was run, nothing was removed


def test_folders_that_cannot_be_prepared_are_not_run() -> None:
    runner = Runner(mkdir=NOT_STARTED)
    statuses, _ = containers(runner)
    assert [statuses[n] for n in st.CONTAINER_NAMES] == ["not_run"] * 3
    assert runner.removed


@pytest.mark.parametrize(
    ("gone", "status"), [(ok(), "failed"), (NOT_STARTED, "not_run"), (fail(2), "not_run")]
)
def test_cleanup_needs_evidence(gone: CommandResult, status: str) -> None:
    statuses, _ = containers(Runner(gone=gone))
    assert statuses["selftest_cleanup"] == status


# --- the Windows selftest as a whole ---------------------------------------------------------

CONF = b"[automount]\nenabled = false\n\n[interop]\nenabled = false\nappendWindowsPath = false\n"
PODMAN_OK = json.dumps({"host": {"security": {"rootless": True}}}).encode()
BINFMT_LIST = b"WSLInterop\nregister\nstatus\n"


def windows_responder(
    probe: ProbeInstance,
    *,
    runner_probe: ProbeInstance | None = None,
    interop: CommandResult | None = None,
    listing: CommandResult | None = None,
    room: Room | None = None,
) -> Respond:
    runner = ProbeInstance(interop_on=False) if runner_probe is None else runner_probe
    room = Room() if room is None else room

    def respond(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if argv == ("wsl.exe", "--version"):
            return ok(u16("2.6.3\r\n"))
        if argv == ("wsl.exe", "--list", "--quiet"):
            return ok(u16("lab-agents\r\nlab-runner\r\n"))
        if argv == ("wsl.exe", "--list", "--verbose"):
            return ok(
                u16("  NAME STATE VERSION\r\n* lab-agents Running 2\r\n  lab-runner Stopped 2\r\n")
            )
        launched = launch_argv(argv)
        if launched is not None:
            assert launched[:2] in (("lab-agents", "alice"), ("lab-runner", "bob"))
            target = probe if launched[0] == "lab-agents" else runner
            return target.start(launched[1], launched[2])
        if argv[:2] == ("wsl.exe", "-d") and argv[3:] == ("--exec", "/usr/bin/id", "-u"):
            return ok(b"1000\n")
        if argv[:2] != ("wsl.exe", "-d"):
            return windows_side(argv, stdin)
        assert argv[5] == "--exec" and argv[6:8] == (
            "/usr/bin/env",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        cmd = argv[8:]
        if cmd == ("test", "-e", agent_room.READY_PATH):
            return ok()
        answer = room.handle(argv[2], argv[4], cmd)
        if answer is None:
            answer = (probe if argv[2] == "lab-agents" else runner).handle(argv[4], cmd, stdin)
        if answer is not None:
            return answer
        if cmd == ("cat", "/etc/wsl.conf"):
            return ok(CONF)
        if cmd == ("cat", "/proc/mounts"):
            return ok(b"none / ext4 rw 0 0\n")
        if cmd == ("sh", "-c", windows.MOUNT_TABLES_SCRIPT):
            return ok(b"none / ext4 rw 0 0\ncomplete\nend\n")
        if cmd[:2] == ("id", "-u"):
            return ok(b"1000\n")
        if cmd[:2] == ("id", "-nG"):
            return ok(cmd[2].encode() + b"\n")
        if cmd[0] == "id":
            return ok(b"1000\n")
        if cmd[:3] == ("find", "/", "("):  # windows.folder_probe
            return ok(b"")
        if cmd == ("sh", "-c", SUDO_PROBE):
            return ok(b"absent\n")
        if cmd == ("ls", "-A", "/mnt"):
            return ok(b"wsl\n")
        if cmd[:2] == ("podman", "info"):
            return ok(PODMAN_OK)
        if cmd == ("ls", "-A", ws.BINFMT):
            return listing or ok(BINFMT_LIST)
        if cmd == ("cat", f"{ws.BINFMT}/WSLInterop"):
            # As observed: the handler stays enabled with interop off.
            return interop or ok(b"enabled\ninterpreter /init\nflags: PF\noffset 0\nmagic 4d5a\n")
        return None

    return respond


def installed_probe(**options: object) -> ProbeInstance:
    """The agent instance as install leaves it: interop off, the counter-test recorded."""
    probe = ProbeInstance(interop_on=False, **options)  # type: ignore[arg-type]
    probe.files[RECORD_PATH] = f"counter_test started sha256={PROBE_SHA}\n".encode()
    return probe


def run_windows(
    *first: Respond,
    probe: ProbeInstance | None = None,
    runner_probe: ProbeInstance | None = None,
    files: dict[str, bytes] | None = None,
    notes: list[str] | None = None,
    room: Room | None = None,
    reasons: dict[str, str] | None = None,
    with_host: bool = False,
    **kwargs: CommandResult,
) -> dict[str, str]:
    """The Windows self-test's results. wsl_host is left out unless asked for: this fake answers
    what the attempts need, not every doctor check (tests/test_hosts_windows.py does those)."""
    probe = installed_probe() if probe is None else probe
    room = Room() if room is None else room
    respond = windows_responder(probe, runner_probe=runner_probe, room=room, **kwargs)
    host = FakeHost(
        responders=[*first, respond],
        files={PROBE_SRC: PROBE_DATA} if files is None else files,
    )
    results = ws.agent_selftest(
        CONFIG,
        host,
        environ=ENVIRON,
        note=(notes if notes is not None else []).append,
        listen=room.listen,
        port=40123,
    )
    for argv, _ in host.calls:
        assert "--unregister" not in argv and "--import" not in argv
        assert "cmd.exe" not in argv
        if POWERSHELL in argv:
            assert argv in (SIGNATURE_ARGV, ADDRESSES_ARGV)
    if not with_host:
        assert results[0].name == ws.WSL_HOST_NAME
        results = results[1:]
    if reasons is not None:
        reasons.update({r.name: r.reason for r in results})
    return {r.name: r.status for r in results}


def test_windows_selftest_all_ok() -> None:
    notes: list[str] = []
    statuses = run_windows(notes=notes)
    # Everything about the runner runs inside the runner instance (runner_selftest).
    assert list(statuses) == list(ws.AGENT_NAMES)
    assert set(statuses.values()) == {"ok"}, statuses
    # The binfmt_misc handler is only information, and here enabled (as observed).
    assert notes[0] == "the agent instance's boot script: finished"
    assert notes[1] == "mounts not on the list: none"
    assert notes[2] == "drive attempt: exit 0, none"
    assert notes[3] == "write attempt in /mnt/wsl: exit 0, absent"
    assert notes[4] == "the runner's marker in /mnt/wsl, as the agent user: exit 1"
    assert "binfmt_misc (information, not a check): a WSLInterop handler is enabled" in notes[5]
    assert notes[6] == "WSL version 2.6.3 (the launch probe was last confirmed on 3.0.5)"
    assert notes[7] == "lab-agents: launch probe: refused_silent, exit 1 after 10 s"
    assert notes[8].startswith("lab-agents: launch probe stderr | <3>WSL (137 - ) ERROR")
    assert notes[9] == "lab-runner: launch probe: refused_silent, exit 1 after 10 s"
    assert any(
        n.startswith("listener on port 40123 in the runner instance (IPv6 on lo: yes): root")
        for n in notes
    )


def test_the_runner_users_start_of_a_windows_program_is_attempted_too() -> None:
    runner = ProbeInstance(interop_on=False, launch=STARTED)
    statuses = run_windows(runner_probe=runner)
    assert statuses["runner_no_windows_programs"] == "failed"
    assert runner.log == [("bob", ("launch", PROBE_PATH))]
    assert statuses["runner_probe_cleanup"] == "ok"


def test_a_refusal_sooner_than_inits_wait_is_not_trusted() -> None:
    quick = ok(wrapper_out(seconds=0.5))  # the same silent end, but after half a second
    statuses = run_windows(probe=installed_probe(launch=quick))
    assert statuses["agent_no_windows_programs"] == "not_run"


def test_a_live_interop_session_fails_even_if_this_start_timed_out() -> None:
    """WSL_INTEROP set: interop is on in the session (init.cpp), whatever this start did."""
    live = ok(wrapper_out(interop_env=True))
    statuses = run_windows(probe=installed_probe(launch=live))
    assert statuses["agent_no_windows_programs"] == "failed"


def test_no_handler_at_all_is_a_refusal() -> None:
    """ENOEXEC from execve with no binfmt handler for MZ: the kernel runs no Windows program."""
    noexec = ok(wrapper_out(errno=8, handlers=[]))
    statuses = run_windows(probe=installed_probe(launch=noexec))
    assert statuses["agent_no_windows_programs"] == "ok"


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (ok(b"absent\n"), "ok"),
        (ok(b"refused\n"), "ok"),
        (ok(b"wrote\n"), "failed"),  # /mnt/wsl as real WSL mounts it, if the user may write
        (ok(b""), "not_run"),
        (NOT_STARTED, "not_run"),
    ],
)
def test_the_agent_users_write_attempt_in_mnt_wsl(answer: CommandResult, status: str) -> None:
    statuses = run_windows(probe=installed_probe(shared=answer))
    assert statuses["agent_cannot_write_mnt_wsl"] == status


def test_the_binfmt_handler_decides_nothing() -> None:
    disabled = ok(b"disabled\n")
    assert set(run_windows(interop=disabled).values()) == {"ok"}
    assert set(run_windows(listing=NOT_STARTED).values()) == {"ok"}


def test_a_started_windows_program_fails() -> None:
    statuses = run_windows(probe=installed_probe(launch=STARTED))
    assert statuses["agent_no_windows_programs"] == "failed"
    # It ran: exit 0 with nothing printed, or any output with exit 1, is no refusal.
    for started in (wrapper_out(exit_code=0, seconds=0.5), wrapper_out(size=3)):
        statuses = run_windows(probe=installed_probe(launch=ok(started)))
        assert statuses["agent_no_windows_programs"] == "failed"


def test_prose_on_stderr_decides_nothing() -> None:
    """WSL's messages are never read: the same facts with any stderr give the same verdict."""
    prose = CommandResult(0, REFUSAL.stdout, b"execvpe(/tmp/x) failed: Exec format error\n")
    statuses = run_windows(probe=installed_probe(launch=prose))
    assert statuses["agent_no_windows_programs"] == "ok"
    no_log = CommandResult(0, REFUSAL.stdout, b"")
    statuses = run_windows(probe=installed_probe(launch=no_log))
    assert statuses["agent_no_windows_programs"] == "ok"


@pytest.mark.parametrize(
    "launch",
    [
        NOT_STARTED,  # timeout: no answer
        fail(1),  # the wrapper failed
        ok(b""),  # no report
        ok(b"not json\n"),
        ok(wrapper_out(raw={"interop_env": False})),  # facts missing
        ok(wrapper_out(exit_code=2)),  # another exit code
        ok(wrapper_out(exit_code=None)),  # killed
        ok(wrapper_out(errno=13)),  # EACCES
        ok(wrapper_out(errno=8)),  # ENOEXEC although WSL's handler is registered
        ok(wrapper_out(handlers=[{**INTEROP_HANDLER, "interpreter": "/usr/bin/x"}])),
        ok(wrapper_out(handlers=[])),  # it ran with no handler for MZ: not WSL's refusal
        ok(wrapper_out(handlers=[{"name": "WSLInterop", "readable": False}])),
        ok(wrapper_out(raw={"interop_env": False, "handlers": None, "exit": 1})),
    ],
)
def test_a_launch_that_ended_otherwise_is_not_run(launch: CommandResult) -> None:
    statuses = run_windows(probe=installed_probe(launch=launch))
    assert statuses["agent_no_windows_programs"] == "not_run"


def test_a_changed_probe_in_the_instance_is_not_run() -> None:
    statuses = run_windows(probe=installed_probe(other_hash=True))
    assert statuses["agent_no_windows_programs"] == "not_run"


@pytest.mark.parametrize(
    ("files", "signature"),
    [
        ({}, SIGNED),
        ({PROBE_SRC: b"no program"}, SIGNED),
        (
            {PROBE_SRC: PROBE_DATA},
            ok(b"HashMismatch|CN=Microsoft Windows, O=Microsoft Corporation, C=US"),
        ),
    ],
)
def test_without_a_verified_probe_nothing_is_run(
    files: dict[str, bytes], signature: CommandResult
) -> None:
    def signed(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return signature if argv == SIGNATURE_ARGV else None

    probe = installed_probe()
    statuses = run_windows(signed, probe=probe, files=files)
    assert statuses["agent_no_windows_programs"] == "not_run"
    assert statuses["agent_programs_counter_test"] == "not_run"
    assert probe.log == []


def test_the_probe_is_removed_or_the_cleanup_fails() -> None:
    probe = installed_probe()
    run_windows(probe=probe)
    assert probe.folders == set() and PROBE_PATH not in probe.files
    statuses = run_windows(probe=installed_probe(rm_code=1))
    assert statuses["agent_probe_cleanup"] == "failed"


@pytest.mark.parametrize(
    ("record", "status"),
    [
        (None, "not_run"),  # an instance made before the counter-test existed
        (b"garbage\n", "not_run"),
        (f"counter_test refused_silent sha256={PROBE_SHA}\n".encode(), "failed"),
        (f"counter_test not_run sha256={PROBE_SHA}\n".encode(), "failed"),
        # Windows updated whoami.exe since install: the earlier start stands (it cannot be
        # repeated without switching interop on again).
        (f"counter_test started sha256={'1' * 64}\n".encode(), "ok"),
    ],
)
def test_the_counter_test_record(record: bytes | None, status: str) -> None:
    probe = installed_probe()
    if record is None:
        del probe.files[RECORD_PATH]
    else:
        probe.files[RECORD_PATH] = record
    statuses = run_windows(probe=probe)
    assert statuses["agent_programs_counter_test"] == status
    assert statuses["agent_no_windows_programs"] == "ok"  # the probe itself still ran


def test_interop_left_on_in_wsl_conf_fails_without_a_launch() -> None:
    def conf_on(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if argv[8:] == ("cat", "/etc/wsl.conf") and argv[2] == "lab-agents":
            return ok(b"[automount]\nenabled = false\n\n[interop]\nenabled = true\n")
        return None

    probe = installed_probe()
    statuses = run_windows(conf_on, probe=probe)
    assert statuses["agent_no_windows_programs"] == "failed"
    assert probe.log == []


def test_drives_fail_when_doctor_sees_a_drive() -> None:
    def drive(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if argv[8:] == ("sh", "-c", windows.MOUNT_TABLES_SCRIPT):
            return ok(b"C:\\ /mnt/c 9p rw,aname=drvfs;path=C:\\ 0 0\ncomplete\nend\n")
        return None

    assert run_windows(drive)["agent_no_windows_drives"] == "failed"


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (ok(b"none\n"), "ok"),
        (ok(b"visible\n"), "failed"),
        (ok(b"refused 32\n"), "not_run"),  # the old mount attempt's answer: no longer made
        (ok(b""), "not_run"),
        (NOT_STARTED, "not_run"),
    ],
)
def test_the_agent_users_attempts_to_reach_a_drive(answer: CommandResult, status: str) -> None:
    assert run_windows(probe=installed_probe(drives=answer))["agent_no_windows_drives"] == status


def test_drives_not_run_when_the_agent_instance_is_missing() -> None:
    def gone(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if argv == ("wsl.exe", "--list", "--quiet"):
            return ok(u16("lab-runner\r\n"))
        return None

    statuses = run_windows(gone)
    assert statuses["agent_no_windows_drives"] == "not_run"
    assert statuses["agent_no_windows_programs"] == "not_run"


# --- the runner host's self-test (inside the runner instance, or on Linux) -------------------


RUNNER_OK = [st.ok(name, "stub") for name in st.RUNNER_NAMES]


def run_runner(
    world: LinuxWorld, *first: Respond, runner_results: list[st.Result] | None = None
) -> list[st.Result]:
    """runner_selftest on the simulated host; runner_checks (which call the runner's own
    functions on this machine) are replaced by `runner_results`, all ok by default."""
    with tempfile.TemporaryDirectory() as folder:
        path, config = write_config(Path(folder))
        launcher = Launcher(path).responder
        host = FakeHost(
            responders=[*first, LocalLinux(world).responder, Runner(prefix=()), launcher]
        )
        real, real_code = st.runner_checks, st.code_check
        st.runner_checks = lambda *_a, **_k: list(runner_results or RUNNER_OK)  # type: ignore[assignment]
        st.code_check = lambda *_a, **_k: st.ok(st.CODE_NAME, "stub")  # type: ignore[assignment]
        try:
            return st.runner_selftest(config, host, DIGEST, SECRET, PROVISIONED_TARGET, EXPECTED)
        finally:
            st.runner_checks, st.code_check = real, real_code


def test_runner_selftest_on_a_provisioned_host() -> None:
    world, _ = provisioned()
    results = run_runner(world)
    statuses = {r.name: r.status for r in results}
    assert list(statuses) == [
        "runner_host",
        *st.RUNNER_NAMES,
        st.CODE_NAME,
        "container_no_network",
        "container_unprivileged",
        "container_secret_export",
        "selftest_cleanup",
        *st.FLOW_NAMES,
    ]
    assert all(v == "ok" for v in statuses.values()), statuses
    assert st.exit_code(results) == 0


def test_runner_selftest_fails_when_the_runner_refuses() -> None:
    world, _ = provisioned()
    refused = [st.failed(name, "refused") for name in st.RUNNER_NAMES]
    results = run_runner(world, runner_results=refused)
    assert st.exit_code(results) == 1


def test_runner_selftest_fails_on_a_wrong_host() -> None:
    world, _ = provisioned()
    world.files[linux.LAUNCHER] = b"#!/bin/sh\nexec something-else\n"
    results = run_runner(world)
    assert results[0].name == "runner_host" and results[0].status == "failed"
    assert "kit_installed" in results[0].reason
    assert st.exit_code(results) == 1


def test_runner_selftest_on_an_empty_host_runs_no_container() -> None:
    world = LinuxWorld()
    statuses = {r.name: r.status for r in run_runner(world)}
    assert statuses["runner_host"] == "not_run"
    assert statuses["container_no_network"] == "not_run"
    assert statuses[st.CODE_NAME] == "not_run"
    assert {statuses[n] for n in st.FLOW_NAMES} == {"not_run"}  # no kit: nothing to drive


# --- runner_checks: the runner's own functions, replaced here (their own tests are PR #2's) ---


class FakeRunner:
    """Stands in for runner.check_output_area, run_container, read_output and clear_output."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.area_error: str | None = None
        self.run_error: str | None = None
        self.outcome = "finished"
        self.exit_code: int | None = 0
        self.output: bytes | None = st.expected_limits(CONFIG)
        self.clear_error = False
        self.calls: list[str] = []
        monkeypatch.setattr(st.runner, "check_output_area", self.check_output_area)
        monkeypatch.setattr(st.runner, "run_container", self.run_container)
        monkeypatch.setattr(st.runner, "read_output", self.read_output)
        monkeypatch.setattr(st.runner, "clear_output", self.clear_output)

    def check_output_area(self, out: Path, limit: int, entries: int) -> int:
        self.calls.append(f"area {out} {limit} {entries}")
        if self.area_error:
            raise st.RunnerError(self.area_error)
        return 0o700

    def run_container(
        self, config: Config, paths: st.RunPaths, digest: str, *, podman: object
    ) -> st.runner.RunResult:
        self.calls.append(f"run {config.run.entry[2]} {paths.out} {config.run.memory}")
        if self.run_error:
            raise st.RunnerError(self.run_error)
        return st.runner.RunResult(
            self.outcome, self.exit_code, b"", b"", False, False, False, "airlock-run-0"
        )

    def read_output(self, out: Path, name: str, config: Config, limit: int) -> bytes:
        if self.output is None:
            raise st.RunnerError("output_missing")
        return self.output

    def clear_output(self, out: Path, entries: int) -> None:
        self.calls.append("clear")
        if self.clear_error:
            raise st.RunnerError("cleanup_failed")


def checks(fake: FakeRunner) -> dict[str, str]:
    results = st.runner_checks(CONFIG, DIGEST)
    assert [r.name for r in results] == list(st.RUNNER_NAMES)
    return {r.name: r.status for r in results}


def test_runner_checks_pass_on_a_host_the_runner_accepts(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRunner(monkeypatch)
    assert set(checks(fake).values()) == {"ok"}
    run = CONFIG.run
    # The project's own limits and the fixed output area; the area is emptied afterwards.
    assert fake.calls == [
        f"area {Path(linux.OUTPUT_AREA)} {64 * 1024 * 1024} {run.output_entries}",
        f"run {st.LIMITS_SCRIPT} {linux.OUTPUT_AREA} {run.memory}",
        "clear",
    ]


@pytest.mark.parametrize("code", ["output_area_unbounded", "output_area_too_large"])
def test_an_output_area_the_runner_refuses_fails(
    monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    fake = FakeRunner(monkeypatch)
    fake.area_error = code
    assert checks(fake)["runner_output_area_capped"] == "failed"


@pytest.mark.parametrize(
    "code", ["controller_not_delegated", "memory_above_host", "run_lock_unavailable"]
)
def test_a_host_where_the_runner_refuses_to_run_fails(
    monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    fake = FakeRunner(monkeypatch)
    fake.run_error = code
    found = checks(fake)
    assert found["runner_run_container"] == "failed"
    assert found["runner_limits_enforced"] == "failed"
    assert "clear" not in fake.calls  # run_container empties or keeps the area itself


def test_limits_the_kernel_does_not_hold_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRunner(monkeypatch)
    fake.output = b"max\n0\n64\nmax 100000\n"
    found = checks(fake)
    assert found["runner_limits_enforced"] == "failed"
    assert found["runner_run_container"] == "ok"


@pytest.mark.parametrize(("outcome", "code"), [("timed_out", None), ("failed", 1)])
def test_a_run_that_does_not_finish_fails(
    monkeypatch: pytest.MonkeyPatch, outcome: str, code: int | None
) -> None:
    fake = FakeRunner(monkeypatch)
    fake.outcome, fake.exit_code = outcome, code
    found = checks(fake)
    assert found["runner_run_container"] == "failed"
    assert found["runner_limits_enforced"] == "not_run"


def test_an_output_area_that_cannot_be_emptied_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRunner(monkeypatch)
    fake.clear_error = True
    assert checks(fake)["runner_run_container"] == "failed"


def test_unreadable_output_is_not_run_for_the_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeRunner(monkeypatch)
    fake.output = None
    found = checks(fake)
    assert found["runner_limits_enforced"] == "not_run"
    assert found["runner_run_container"] == "failed"


@pytest.mark.parametrize(
    ("cpus", "line"),
    [("1", b"100000 100000\n"), ("0.5", b"50000 100000\n"), ("2.25", b"225000 100000\n")],
)
def test_expected_cpu_quota(cpus: str, line: bytes) -> None:
    config = dataclasses.replace(CONFIG, run=dataclasses.replace(CONFIG.run, cpus=cpus))
    assert st.expected_limits(config).endswith(line)
    assert st.expected_limits(config).startswith(b"268435456\n0\n64\n")


# --- the agent instance's hardening, attempted (hosts/agent_room.py) -------------------------


def test_an_agent_instance_without_its_boot_script_fails_every_channel() -> None:
    """An agent instance whose boot script did not run (an old instance, or a race at start):
    every channel open again, and the self-test says so."""
    room = Room(closed=False, rules=False)
    statuses = run_windows(room=room)
    for name in (
        "agent_cannot_write_mnt_wsl",
        "agent_no_wslg",
        "agent_no_gpu_share",
        "agent_no_local_listener",
        "agent_no_windows_host",
    ):
        assert statuses[name] == "failed", name
    assert room.marker is None  # the runner's marker is removed again
    assert room.listener is not None and room.listener.closed


def test_shares_closed_but_rules_missing_fails_only_the_network() -> None:
    statuses = run_windows(room=Room(rules=False))
    assert statuses["agent_no_local_listener"] == "failed"
    assert statuses["agent_no_windows_host"] == "failed"
    assert statuses["agent_no_wslg"] == statuses["agent_no_gpu_share"] == "ok"


def test_counter_tests_that_fail_make_the_attempt_prove_nothing() -> None:
    # Windows' firewall: root is refused too. ok, with the note in the printed result.
    reasons: dict[str, str] = {}
    statuses = run_windows(room=Room(windows_open=False), reasons=reasons)
    assert statuses["agent_no_windows_host"] == "ok"
    assert reasons["agent_no_windows_host"] == ws.FIREWALL_NOTE
    assert "the Windows firewall did the blocking" in ws.FIREWALL_NOTE
    assert "kit's own rule was not shown" in ws.FIREWALL_NOTE
    # Root and the agent user both blocked, but the agent's own rules missing: the agent user's
    # attempt times out instead of a refusal at once, so the kit's rule is shown missing.
    reasons.clear()
    statuses = run_windows(room=Room(windows_open=False, rules=False), reasons=reasons)
    assert statuses["agent_no_windows_host"] == "failed"
    assert "timed out" in reasons["agent_no_windows_host"]
    statuses = run_windows(room=Room(windows_listen=False))
    assert statuses["agent_no_windows_host"] == "not_run"  # mirrored networking


def test_wslg_absent_for_the_agent_is_ok_even_where_wslg_does_not_run() -> None:
    statuses = run_windows(room=Room(wslg=False))
    assert statuses["agent_no_wslg"] == "ok"


def test_the_x_servers_abstract_socket_is_attempted() -> None:
    """No unmount reaches an abstract socket: if the X server listens on one, it fails."""
    statuses = run_windows(room=Room(abstract_refused=False))
    assert statuses["agent_no_wslg"] == "failed"


@pytest.mark.parametrize(
    "line",
    [b"absent\n", b"/tmp/elsewhere\n", b"/mnt/wsl/airlock-marker.../x\n"],
)
def test_without_a_runner_marker_the_write_attempt_alone_decides(line: bytes) -> None:
    def no_marker(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if argv[-3:] == ("sh", "-c", agent_room.MARKER_SCRIPT):
            return ok(line)
        return None

    statuses = run_windows(no_marker)
    assert statuses["agent_cannot_write_mnt_wsl"] == "ok"


def test_the_local_listener_counts_the_agent_users_connection() -> None:
    """The agent user's own report says refused, but the listener counted two connections."""

    def lying(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if argv[-6:-2] == ("python3", "-I", "-c", agent_room.LISTEN):
            return ok(b"ready v6\naccepted tcp4=2 tcp6=1 udp=1\n")
        return None

    statuses = run_windows(lying)
    assert statuses["agent_no_local_listener"] == "failed"


def test_the_windows_listener_counts_connections() -> None:
    import socket
    import time

    opened = ws.windows_listener("127.0.0.1")
    assert not isinstance(opened, str)
    try:
        socket.create_connection(("127.0.0.1", opened.port), timeout=3).close()
        deadline = time.monotonic() + 5
        while opened.accepted() < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert opened.accepted() == 1
    finally:
        opened.close()
    assert isinstance(ws.windows_listener("256.0.0.1"), str)


@pytest.mark.parametrize(
    "name",
    ["CONNECT", "LISTEN", "GPU_SCRIPT", "MARKER_SCRIPT", "PRIVILEGED_SCRIPT", "NNP_LOOK"],
)
def test_scripts_passed_as_arguments_survive_a_windows_command_line(name: str) -> None:
    """A NUL ends a Windows command-line argument, and wsl.exe drops an empty one (observed):
    every script passed on the command line is printable ASCII, newlines and tabs."""
    text = getattr(agent_room, name)
    assert text and all(c in "\n\t" or " " <= c <= "~" for c in text), name


def test_a_refusal_that_times_out_fails_the_listener_and_windows_host_checks() -> None:
    """Round 9: the rules promise a refusal at once; a lost refusal (a timeout) fails."""
    reasons: dict[str, str] = {}
    statuses = run_windows(room=Room(refusal="timeout"), reasons=reasons)
    assert statuses["agent_no_local_listener"] == "failed"
    assert statuses["agent_no_windows_host"] == "failed"
    assert "timed out" in reasons["agent_no_local_listener"]


def test_udp_and_ipv6_on_lo_are_attempted_and_counted() -> None:
    notes: list[str] = []
    room = Room()
    statuses = run_windows(room=room, notes=notes)
    assert statuses["agent_no_local_listener"] == "ok"
    assert room.local_accepted == {"tcp4": 1, "tcp6": 1, "udp": 1}  # root's, one each
    # Without IPv6 on lo, ::1 is left out and said so.
    reasons: dict[str, str] = {}
    statuses = run_windows(room=Room(v6=False), reasons=reasons)
    assert statuses["agent_no_local_listener"] == "ok"
    assert "::1 was not tried" in reasons["agent_no_local_listener"]


def test_every_address_of_the_windows_host_is_attempted() -> None:
    reasons: dict[str, str] = {}
    room = Room()
    statuses = run_windows(room=room, reasons=reasons)
    assert statuses["agent_no_windows_host"] == "ok"
    assert set(room.listeners) == {"172.20.0.1", "203.0.113.7"}
    assert all(m.count == 1 for m in room.listeners.values())  # root's, the counter-test
    assert "203.0.113.7" in reasons["agent_no_windows_host"]
    # The firewall refuses root on the public address only: ok, with a note naming it.
    reasons.clear()
    statuses = run_windows(room=Room(reached=()), reasons=reasons)
    assert statuses["agent_no_windows_host"] == "ok"
    assert "on 203.0.113.7 root is not let through either" in reasons["agent_no_windows_host"]


def test_a_set_uid_program_raises_nothing_in_the_agents_session() -> None:
    room = Room()
    statuses = run_windows(room=room)
    assert statuses["agent_no_new_privileges"] == "ok"
    assert not room.nnp_made  # the set-uid copy is removed again
    statuses = run_windows(room=Room(nnp=False))
    assert statuses["agent_no_new_privileges"] == "failed"


def test_every_agent_attempt_waits_for_the_marker() -> None:
    """WSL may stop the idle agent instance between checks: each attempt waits for the
    marker first, and one that cannot is not_run, not a false result."""
    waits: list[int] = []

    def no_marker(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if argv[-3:] == ("test", "-e", agent_room.READY_PATH):
            waits.append(1)
            return CommandResult(1, b"", b"")
        return None

    statuses = run_windows(no_marker)
    runner_side = ws.AGENT_NAMES[5:7]  # attempted in the runner instance: no marker needed
    assert {n: s for n, s in statuses.items() if n not in runner_side} == {
        n: "not_run" for n in ws.AGENT_NAMES if n not in runner_side
    }
    assert len(waits) > 40 * 5  # it waited before each attempt


def test_the_off_host_ipv6_attempt_must_be_refused_where_ipv6_is_routed() -> None:
    """Round 9 (Codex): IPv6 off the host has its own rule (::1 is refused by the loopback
    rule first). Where IPv6 is routed the agent user must be refused at once; where it is not
    (root fails alike) the result says the rule was not exercised."""
    reasons: dict[str, str] = {}
    statuses = run_windows(room=Room(v6_route=True), reasons=reasons)
    assert statuses["agent_no_local_listener"] == "ok"
    assert "refused at once on IPv6 off the host" in reasons["agent_no_local_listener"]
    statuses = run_windows(room=Room(v6_route=True, v6_refusal="timeout"))
    assert statuses["agent_no_local_listener"] == "failed"  # the IPv6 rule is gone
    statuses = run_windows(room=Room(v6_route=True, v6_refusal="error OSError"))
    assert statuses["agent_no_local_listener"] == "not_run"  # root routed, the agent not
    reasons.clear()
    statuses = run_windows(room=Room(), reasons=reasons)
    assert statuses["agent_no_local_listener"] == "ok"
    assert "no IPv6 route" in reasons["agent_no_local_listener"]


def test_unreadable_windows_addresses_make_the_windows_host_check_not_run() -> None:
    """Codex, round 9: a failed Get-NetIPAddress is not an empty list of addresses."""

    def no_addresses(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return CommandResult(1, b"", b"") if argv == ADDRESSES_ARGV else None

    reasons: dict[str, str] = {}
    statuses = run_windows(no_addresses, reasons=reasons)
    assert statuses["agent_no_windows_host"] == "not_run"
    assert "Get-NetIPAddress" in reasons["agent_no_windows_host"]


def test_the_secret_on_the_containers_stderr_is_kept() -> None:
    """Codex, round 9: what the secret's container prints on stderr is searched too."""
    printed = CommandResult(0, b"", b"debug: " + SECRET.encode() + b"\n")
    kept: list[bytes] = []
    st.container_checks(
        CONFIG, FakeHost(responders=[Runner(secret=printed)]), list(PREFIX), DIGEST, SECRET, kept
    )
    assert any(SECRET.encode() in k for k in kept)


def test_a_broken_prerequisite_fails_the_windows_selftest() -> None:
    """Codex, round 9: the attempts prove nothing if the agent user can become root; doctor's
    checks of the Windows half are part of the self-test's result (wsl_host)."""

    def sudo_works(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if CONFIG.windows.agent_user in argv and argv[-3:] == ("sh", "-c", SUDO_PROBE):
            return CommandResult(0, b"present\n", b"")
        if CONFIG.windows.agent_user in argv and argv[-3:] == ("sudo", "-n", "true"):
            return CommandResult(0, b"", b"")
        return None

    reasons: dict[str, str] = {}
    statuses = run_windows(sudo_works, with_host=True, reasons=reasons)
    assert statuses[ws.WSL_HOST_NAME] == "failed"
    assert "agent_user_no_sudo" in reasons[ws.WSL_HOST_NAME]


def test_the_windows_selftest_names_the_listener_doctor_found() -> None:
    def listening(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if "ss" not in argv:
            return None
        line = b'tcp LISTEN 0 5 127.0.0.1:80 0.0.0.0:* users:(("web",pid=9,fd=3))\n'
        return CommandResult(0, line, b"")

    notes: list[str] = []
    assert run_windows(listening, with_host=True, notes=notes)[ws.WSL_HOST_NAME] == "failed"
    line = 'doctor: runner_no_listeners: tcp 127.0.0.1:80 users:(("web",pid=9,fd=3))'
    assert notes.count(line) == 1


def test_wsl_host_is_ok_only_when_every_windows_check_is() -> None:
    from agent_airlock.hosts import windows

    good = [windows.Check(n, "ok") for n in windows.CHECK_NAMES]
    assert ws.wsl_host_result(good).status == "ok"
    missing = good[1:]
    assert ws.wsl_host_result(missing).status == "not_run"
    unread = [windows.Check(good[0].name, "missing"), *good[1:]]
    assert ws.wsl_host_result(unread).status == "not_run"
    wrong = [windows.Check(good[0].name, "wrong"), *good[1:]]
    assert ws.wsl_host_result(wrong).status == "failed"
    # The runner's shares are a known limit of WSL (Codex): not a failure here.
    shared = [windows.Check(c.name, "wrong" if c.name in windows.SHARE_CHECKS else c.status)
              for c in good]  # fmt: skip
    assert ws.wsl_host_result(shared).status == "ok"
    assert (
        ws.wsl_host_result([c for c in good if c.name not in windows.SHARE_CHECKS]).status == "ok"
    )


def test_the_secret_in_ledger_verify_output_fails(tmp_path: Path) -> None:
    """Codex, round 9: ledger-verify runs before the secret is searched, so its output counts."""

    def leaky(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        if argv[0] == linux.LAUNCHER and argv[3] == "ledger-verify":
            return CommandResult(0, b"ok\n", b"debug: " + SECRET.encode() + b"\n")
        return None

    statuses, _ = flow(tmp_path, None, (), leaky)
    assert statuses["secret_not_in_kit_output"] == "failed"


def test_a_set_uid_program_left_behind_fails_the_nnp_check() -> None:
    """Codex, round 9: the root-owned set-uid test program is a route to root if left."""
    reasons: dict[str, str] = {}
    statuses = run_windows(room=Room(nnp_removable=False), reasons=reasons)
    assert statuses["agent_no_new_privileges"] == "failed"
    assert "could not be removed" in reasons["agent_no_new_privileges"]


def test_an_address_without_a_listener_makes_the_windows_host_check_not_run() -> None:
    """Codex, round 9: a Windows address that could not be tried is not shown refused."""
    reasons: dict[str, str] = {}
    room = Room(unbindable=("203.0.113.7",))
    statuses = run_windows(room=room, reasons=reasons)
    assert statuses["agent_no_windows_host"] == "not_run"
    assert "203.0.113.7" in reasons["agent_no_windows_host"]
    assert all(m.closed for m in room.listeners.values())


def test_a_newer_wsl_keeps_the_verdict_and_says_it_is_unconfirmed() -> None:
    """The probe's facts still decide; the result line itself names both versions."""

    def newer(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return ok(u16("WSL-Version: 9.1.0\r\n")) if argv == ("wsl.exe", "--version") else None

    notes: list[str] = []
    reasons: dict[str, str] = {}
    statuses = run_windows(newer, notes=notes, reasons=reasons)
    for name in ("agent_no_windows_programs", "runner_no_windows_programs"):
        assert statuses[name] == "ok"
        assert reasons[name].endswith(
            "(installed WSL 9.1.0; this check was last confirmed on 3.0.5 and has not been"
            " confirmed on 9.1.0 yet)"
        )
    assert "WSL version 9.1.0 (the launch probe was last confirmed on 3.0.5)" in notes


def test_the_confirmed_or_an_older_wsl_adds_nothing_to_the_reason() -> None:
    reasons: dict[str, str] = {}
    run_windows(reasons=reasons)
    assert "confirmed" not in reasons["agent_no_windows_programs"]


def test_an_unreadable_wsl_version_leaves_the_launch_checks_not_run() -> None:
    def unreadable(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return CommandResult(1, b"", b"") if argv == ("wsl.exe", "--version") else None

    reasons: dict[str, str] = {}
    statuses = run_windows(unreadable, reasons=reasons)
    for name in ("agent_no_windows_programs", "runner_no_windows_programs"):
        assert statuses[name] == "not_run"  # doctor stops first here; the check's own guard below
    # With doctor's answer given, the launch checks' own guard: no version, no verdict.
    host = FakeHost(
        responders=[unreadable, windows_responder(installed_probe(), room=Room())],
        files={PROBE_SRC: PROBE_DATA},
    )
    found = ws.programs_checks(host, "lab-agents", "alice", windows.OK, ENVIRON, [].append)
    assert (found[0].name, found[0].status, found[0].reason) == (
        "agent_no_windows_programs",
        "not_run",
        "the WSL version cannot be read",
    )
    runner = ws.runner_programs_checks(host, "lab-runner", "bob", windows.OK, ENVIRON, [].append)
    assert (runner[0].status, runner[0].reason) == ("not_run", "the WSL version cannot be read")


# --- the code of a commit, with real git; the container is stood in for ------------------------


def code_results(
    monkeypatch: pytest.MonkeyPatch,
    parent: Path,
    seen: Callable[[Path], CommandResult],
) -> st.Result:
    """code_check with a `podman run` that answers from the folder it would mount."""
    mounted: list[Path] = []
    data_parent = parent.with_name("data")
    data_parent.mkdir(mode=0o700, exist_ok=True)

    def argv(_config: Config, paths: st.RunPaths, _digest: str, _name: str) -> list[str]:
        mounted.append(Path(paths.code))  # not the runner's own: it takes no Windows path
        assert (Path(paths.data) / st.DATA_FILE).read_bytes() == st.DATA_BYTES
        return ["podman", "run"]

    def respond(command: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return seen(mounted[-1]) if command == ("podman", "run") else ok()

    monkeypatch.setattr(st, "podman_argv", argv)
    monkeypatch.setattr(st.zone, "check_code_dir", lambda: None)
    monkeypatch.setattr(st.zone, "check_data_dir", lambda: None)
    host = FakeHost(responders=[respond])
    return st.code_check(CONFIG, host, DIGEST, str(parent), str(data_parent))


def as_the_container(folder: Path) -> CommandResult:
    names = "".join(f"{p.name}\n" for p in sorted(folder.iterdir()))
    step = (folder / "run" / "step.txt").read_bytes()
    return ok(step + names.encode("ascii") + st.DATA_BYTES)


@pytest.fixture
def code_parent(tmp_path: Path) -> Path:
    parent = tmp_path / "code"
    parent.mkdir(mode=0o700)
    return parent


def test_code_of_a_commit_arrives(monkeypatch: pytest.MonkeyPatch, code_parent: Path) -> None:
    result = code_results(monkeypatch, code_parent, as_the_container)
    assert result.status == "ok", result
    assert [p.name for p in code_parent.iterdir()] == [".lock"]


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (ok(b"something else\n"), "failed"),
        (fail(1), "failed"),
        (fail(124), "failed"),
        (fail(125), "not_run"),
        (fail(126), "not_run"),
        (fail(127), "not_run"),
        (fail(128), "failed"),
    ],
)
def test_code_that_does_not_arrive_is_not_ok(
    monkeypatch: pytest.MonkeyPatch, code_parent: Path, answer: CommandResult, status: str
) -> None:
    assert code_results(monkeypatch, code_parent, lambda _: answer).status == status


def test_a_missing_code_folder_parent_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result = code_results(monkeypatch, tmp_path / "absent", as_the_container)
    assert result.status == "failed" and "bad_parent" in result.reason


@pytest.mark.parametrize("name", ["check_code_dir", "check_data_dir"])
def test_a_refused_folder_place_fails(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse() -> None:
        raise st.zone.ZoneError("own_folder_open_to_others")

    monkeypatch.setattr(st.zone, "check_code_dir", lambda: None)
    monkeypatch.setattr(st.zone, "check_data_dir", lambda: None)
    monkeypatch.setattr(st.zone, name, refuse)
    result = st.code_check(CONFIG, FakeHost(), DIGEST)
    assert result.status == "failed" and "own_folder_open_to_others" in result.reason


def test_a_code_folder_left_behind_fails(
    monkeypatch: pytest.MonkeyPatch, code_parent: Path
) -> None:
    left = code_parent / "left"
    (left / "run").mkdir(parents=True)
    (left / "run" / "step.txt").write_bytes(st.CODE_FILES["run/step.txt"])

    @contextlib.contextmanager
    def keeps_it(*_: object) -> Iterator[Path]:
        yield left

    monkeypatch.setattr(st, "code_folder", keeps_it)
    result = code_results(monkeypatch, code_parent, lambda _: ok(st.CODE_SEEN))
    assert result.status == "failed" and "still there" in result.reason


def test_podman_without_git_runs_no_code_check() -> None:
    world, _ = provisioned()
    world.git = None
    found = {r.name: r for r in run_runner(world)}
    assert found[st.CODE_NAME].status == "not_run" and "git" in found[st.CODE_NAME].reason
    assert found["container_no_network"].status == "ok"


@pytest.mark.parametrize("busy", [False, True])
def test_the_code_check_runs_its_container_under_the_run_lock(
    busy: bool,
    monkeypatch: pytest.MonkeyPatch,
    code_parent: Path,
    lock_held: list[bool],
) -> None:
    seen: list[bool] = []

    def container(folder: Path) -> CommandResult:
        seen.append(bool(lock_held))
        return as_the_container(folder)

    if busy:

        def refuse() -> None:
            raise st.runner.RunnerError("other_run_present")

        monkeypatch.setattr(st.runner, "run_lock", refuse)
    result = code_results(monkeypatch, code_parent, container)
    if busy:
        assert result.status == "not_run" and "other_run_present" in result.reason
        assert seen == []
    else:
        assert result.status == "ok" and seen == [True]


@pytest.mark.parametrize("busy", [False, True])
def test_the_container_checks_run_under_the_run_lock(
    busy: bool, monkeypatch: pytest.MonkeyPatch, lock_held: list[bool]
) -> None:
    seen: list[bool] = []

    class Watching(Runner):
        def __call__(self, cmd: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
            if cmd[: len(PREFIX) + 2] == (*PREFIX, "podman", "run"):
                seen.append(bool(lock_held))
            return super().__call__(cmd, stdin)

    if busy:

        def refuse() -> None:
            raise st.runner.RunnerError("other_run_present")

        monkeypatch.setattr(st.runner, "run_lock", refuse)
    results, _ = containers(Watching())
    if busy:
        assert seen == []
        assert [results[n] for n in st.CONTAINER_NAMES] == ["not_run"] * 3
    else:
        assert seen == [True] * 3
