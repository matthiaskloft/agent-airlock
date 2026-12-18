"""`selftest`: gate and ledger checks for real, container and agent checks against a fake host."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest
from fakehost import FakeHost, fail, ok, u16

from agent_airlock import selftest as st
from agent_airlock.config import Config, ExportRules, RunSettings, WindowsHost
from agent_airlock.hosts import windows_selftest as ws
from agent_airlock.hosts.windows import CommandResult

DIGEST = "sha256:" + "1f" * 32
RULES = ExportRules(max_lines=1, estimate_digits=4, n_base=10, count_base=5, count_mask_below=10)
CONFIG = Config(
    name="example",
    export=RULES,
    runs_per_day=0,
    run=RunSettings(entry=("Rscript", "analysis.R"), steps=("run",), memory="256m", pids=64),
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


# --- gate and ledger, for real ---------------------------------------------------------------


def test_gate_checks_pass_with_the_rules_of_a_project() -> None:
    results = st.gate_checks(RULES, SECRET, st.secret_export(SECRET))
    assert [(r.name, r.status) for r in results] == [
        ("gate_refuses_bad_export", "ok"),
        ("gate_accepts_good_export", "ok"),
        ("secret_not_in_refusal_or_ledger", "ok"),
        ("ledger_verifies", "ok"),
    ]


@pytest.mark.parametrize(
    "rules",
    [
        ExportRules(max_lines=1, estimate_digits=1, n_base=1, count_base=1, count_mask_below=2),
        ExportRules(
            max_lines=100000, estimate_digits=8, n_base=1000, count_base=1000, count_mask_below=1000
        ),
    ],
)
def test_gate_checks_fit_any_allowed_rules(rules: ExportRules) -> None:
    assert all(r.status == "ok" for r in st.gate_checks(rules, SECRET, None))


def test_planted_export_without_the_secret_fails() -> None:
    results = {r.name: r for r in st.gate_checks(RULES, SECRET, st.good_export(RULES))}
    assert results["secret_not_in_refusal_or_ledger"].status == "failed"


def test_bad_secret_form_fails_closed() -> None:
    assert [r.status for r in st.gate_checks(RULES, "Not Allowed!", None)] == ["failed"]


def test_invented_secret_has_the_expected_form() -> None:
    first, second = st.invented_secret(), st.invented_secret()
    assert first != second
    assert st._SECRET.fullmatch(first)


def test_refusal_text_holds_codes_not_values() -> None:
    from agent_airlock import export

    _, findings = export.parse_export(st.secret_export(SECRET), RULES)
    text = st.refusal_text(findings)
    assert "bad_value" in text and SECRET not in text


# --- parsing container output ----------------------------------------------------------------


def test_parse_network_accepts_only_lo_no_route_and_refused() -> None:
    assert st.parse_network(NET_OK) is None
    assert st.parse_network(NET_OK.replace(b"    lo:", b"  eth0: 1\n    lo:")) is not None
    assert st.parse_network(NET_OK.replace(b"Gateway\n", b"Gateway\neth0\t0\t1\n")) is not None
    assert st.parse_network(NET_OK.replace(b"refused", b"connected")) is not None
    assert st.parse_network(NET_OK.replace(b"refused", b"no_tool")) is not None
    assert st.parse_network(b"garbage") is not None
    assert st.parse_network(b"\xff") is not None


def test_parse_privileges() -> None:
    assert st.parse_privileges(PRIV_OK) is None
    assert st.parse_privileges(PRIV_OK.replace(b"65534\n65534", b"0\n0")) is not None
    assert st.parse_privileges(PRIV_OK.replace(b"CapEff:\t0000", b"CapEff:\t00a0")) is not None
    assert st.parse_privileges(PRIV_OK.replace(b"NoNewPrivs:\t1", b"NoNewPrivs:\t0")) is not None
    assert st.parse_privileges(PRIV_OK.replace(b"CapPrm", b"CapBnd")) is not None
    assert st.parse_privileges(b"") is not None


# --- container checks against a fake runner instance -----------------------------------------


class Runner:
    """Answers the commands of the container checks; the prefix is stripped first."""

    def __init__(self, prefix: tuple[str, ...], **faults: CommandResult) -> None:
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
                return ok(PRIV_OK)
            if script == st.SECRET_SCRIPT:
                return ok()
        if cmd == ("cat", f"{FOLDER}/out/export.tsv"):
            return ok(st.secret_export(SECRET))
        if cmd == ("podman", "unshare", "rm", "-rf", "--", FOLDER):
            self.removed = True
            return ok()
        if cmd == ("test", "-e", FOLDER):
            return fail(1) if self.removed else ok()
        return None


PREFIX = ("wsl.exe", "-d", "lab-runner", "-u", "bob", "--")


def test_container_checks_pass_and_clean_up() -> None:
    runner = Runner(PREFIX)
    host = FakeHost(responders=[runner])
    results, planted = st.container_checks(CONFIG, host, list(PREFIX), DIGEST, SECRET)
    assert [(r.name, r.status) for r in results] == [
        ("container_no_network", "ok"),
        ("container_unprivileged", "ok"),
        ("container_secret_export", "ok"),
        ("selftest_cleanup", "ok"),
    ]
    assert planted == st.secret_export(SECRET)
    assert runner.removed


def test_container_checks_clean_up_when_a_container_fails() -> None:
    runner = Runner(PREFIX, network=fail(125))
    results, _ = st.container_checks(
        CONFIG, FakeHost(responders=[runner]), list(PREFIX), DIGEST, SECRET
    )
    assert {r.name: r.status for r in results}["container_no_network"] == "failed"
    assert runner.removed


def test_container_checks_fail_on_an_unapproved_image() -> None:
    runner = Runner(PREFIX)
    other = "sha256:" + "2e" * 32
    results, planted = st.container_checks(
        CONFIG, FakeHost(responders=[runner]), list(PREFIX), other, SECRET
    )
    assert planted is None
    assert [r.status for r in results[:3]] == ["failed"] * 3
    assert runner.removed


@pytest.mark.parametrize("out", [b"/tmp/other\n", b"/tmp/airlock-selftest.a/../x\n", b""])
def test_container_checks_refuse_an_odd_temporary_folder(out: bytes) -> None:
    host = FakeHost(responders=[lambda argv, _: ok(out)])
    results, planted = st.container_checks(CONFIG, host, list(PREFIX), DIGEST, SECRET)
    assert planted is None and all(r.status == "failed" for r in results)
    assert len(host.calls) == 1  # nothing else was run, nothing was removed


def test_container_checks_report_a_failed_cleanup() -> None:
    runner = Runner(PREFIX, test=ok())
    results, _ = st.container_checks(
        CONFIG, FakeHost(responders=[runner]), list(PREFIX), DIGEST, SECRET
    )
    assert results[-1] == st.failed("selftest_cleanup", "the temporary folder is still there")


# --- the Windows selftest as a whole ---------------------------------------------------------

CONF = b"[automount]\nenabled = false\n\n[interop]\nenabled = false\nappendWindowsPath = false\n"
PODMAN_OK = json.dumps({"host": {"security": {"rootless": True}}}).encode()


def windows_responder(
    interop: bytes = b"disabled\ninterpreter /init\n", start_program: bool = False
) -> object:
    def respond(argv: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if argv == ("wsl.exe", "--version"):
            return ok(u16("2.6.3\r\n"))
        if argv == ("wsl.exe", "--list", "--quiet"):
            return ok(u16("lab-agents\r\nlab-runner\r\n"))
        if argv == ("wsl.exe", "--list", "--verbose"):
            return ok(
                u16("  NAME STATE VERSION\r\n* lab-agents Running 2\r\n  lab-runner Stopped 2\r\n")
            )
        if argv[:2] != ("wsl.exe", "-d"):
            return None
        cmd = argv[6:]
        if cmd == ("cat", "/etc/wsl.conf"):
            return ok(CONF)
        if cmd == ("cat", "/proc/mounts"):
            return ok(b"none / ext4 rw 0 0\n")
        if cmd[:2] == ("id", "-u"):
            return ok(b"1000\n")
        if cmd[:2] == ("id", "-nG"):
            return ok(cmd[2].encode() + b"\n")
        if cmd[0] == "id":
            return ok(b"1000\n")
        if cmd[0] == "sudo":
            return fail(1)
        if cmd == ("ls", "-A", "/mnt"):
            return ok(b"wsl\n")
        if cmd[:2] == ("podman", "info"):
            return ok(PODMAN_OK)
        if cmd == ("true",):
            return ok()
        if cmd[0] in ("cmd.exe", "powershell.exe"):
            return ok() if start_program else fail(1)
        if cmd == ("ls", "-A", ws.BINFMT):
            return ok(b"WSLInterop\nregister\nstatus\n")
        if cmd == ("cat", f"{ws.BINFMT}/WSLInterop"):
            return ok(interop)
        return None

    return respond


def run_windows(**kwargs: object) -> dict[str, str]:
    host = FakeHost(responders=[windows_responder(**kwargs), Runner(PREFIX)])  # type: ignore[list-item]
    results = ws.selftest(CONFIG, host, DIGEST, SECRET)
    for argv, _ in host.calls:
        assert "--unregister" not in argv and "--import" not in argv
    return {r.name: r.status for r in results}


def test_windows_selftest_all_ok() -> None:
    statuses = run_windows()
    assert list(statuses) == [
        "agent_no_windows_drives",
        "agent_no_windows_programs",
        "container_no_network",
        "container_unprivileged",
        "container_secret_export",
        "selftest_cleanup",
        "gate_refuses_bad_export",
        "gate_accepts_good_export",
        "secret_not_in_refusal_or_ledger",
        "ledger_verifies",
    ]
    assert set(statuses.values()) == {"ok"}, statuses


def test_windows_selftest_fails_when_interop_is_enabled() -> None:
    assert run_windows(interop=b"enabled\n")["agent_no_windows_programs"] == "failed"


def test_windows_selftest_fails_when_a_windows_program_starts() -> None:
    assert run_windows(start_program=True)["agent_no_windows_programs"] == "failed"


def test_windows_selftest_without_a_runner_fails_the_data_zone_checks() -> None:
    def no_podman(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return fail(127) if "podman" in argv else None

    host = FakeHost(responders=[no_podman, windows_responder()])  # type: ignore[list-item]
    statuses = {r.name: r.status for r in ws.selftest(CONFIG, host, DIGEST, SECRET)}
    assert statuses["container_no_network"] == "failed"
    assert statuses["secret_not_in_refusal_or_ledger"] == "failed"
    assert statuses["gate_accepts_good_export"] == "ok"


def test_windows_selftest_fails_drives_when_doctor_does() -> None:
    def drive(argv: tuple[str, ...], _: bytes | None) -> CommandResult | None:
        return (
            ok(b"C:\\ /mnt/c 9p rw,aname=drvfs;path=C:\\ 0 0\n")
            if argv[6:] == ("cat", "/proc/mounts")
            else None
        )

    host = FakeHost(responders=[drive, windows_responder(), Runner(PREFIX)])  # type: ignore[list-item]
    statuses = {r.name: r.status for r in ws.selftest(replace(CONFIG), host, DIGEST, SECRET)}
    assert statuses["agent_no_windows_drives"] == "failed"
