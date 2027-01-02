"""`airlock_setup.py --check` on invented computers; no test looks at the real one."""

import ast
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from agent_airlock import cli
from agent_airlock.config import WindowsHost
from agent_airlock.hosts import plan, windows, windows_install

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tools" / "airlock_setup.py"
_SPEC = importlib.util.spec_from_file_location("airlock_setup", SOURCE)
assert _SPEC is not None and _SPEC.loader is not None
setup: Any = importlib.util.module_from_spec(_SPEC)
sys.modules["airlock_setup"] = setup
_SPEC.loader.exec_module(setup)

BS = "\\"
SYSTEM32 = "C:" + BS + "Windows" + BS + "System32"
PROFILE = "C:" + BS + "Users" + BS + "example"
LOCAL = PROFILE + BS + "AppData" + BS + "Local"
INSTANCES = LOCAL + BS + "agent-airlock" + BS + "wsl"
WSL_FOLDER = "C:" + BS + "Program Files" + BS + "WSL"
# Windows as it is handed out: it asks, and "Administrator protection" is not set.
POLICIES = {"EnableLUA": 1, "ConsentPromptBehaviorAdmin": 5}
GIB = 1024**3


def utf16(text: str, bom: bool = False) -> bytes:
    return (b"\xff\xfe" if bom else b"") + text.encode("utf-16-le")


# What an ordinary account that is an administrator gets from whoami, on a German Windows:
# the names are translated, the numbers are not. The console's own code page, not UTF-8.
ADMIN_GROUPS = (
    '"Jeder","Bekannte Gruppe","S-1-1-0","Verbindliche Gruppe"\r\n'
    '"VORDEFINIERT\\Administratoren","Alias","S-1-5-32-544",'
    '"Gruppe, die nur zum Ablehnen verwendet wird"\r\n'
    '"Verbindliche Beschriftung\\Mittlere Stufe","Bezeichnung","S-1-16-8192",""\r\n'
).encode("cp850")
PROCESSES = (
    b'"System Idle Process","0","Services","0","8 K"\r\n'
    b'"explorer.exe","4321","Console","1","90.000 K"\r\n'
)


def connect(address: str) -> tuple[str, ...]:
    return setup._connect(address)


class Invented:
    """A computer with invented answers; remembers every command asked for."""

    def __init__(
        self,
        *,
        answers: Mapping[tuple[str, ...], "tuple[int, bytes] | None"] | None = None,
        build: int = 26100,
        free: int = 200 * GIB,
        paths: tuple[str, ...] = (),
        policies: Mapping[str, int] | None = None,
        registered: int = 0,
        environ: Mapping[str, str] | None = None,
        no_wsl_file: bool = False,
    ) -> None:
        self.answers: dict[tuple[str, ...], tuple[int, bytes] | None] = {
            setup.WSL_VERSION: (0, utf16("WSL-Version: 2.4.13.0\r\nKernelversion: 5.15\r\n")),
            setup.WSL_LIST: (0, b""),
            setup.GROUPS: (0, ADMIN_GROUPS),
            setup.PROCESSES: (0, PROCESSES),
        }
        for _, addresses in setup.ADDRESSES:
            for address in addresses:
                self.answers[connect(address)] = (0, b"200")
        self.answers.update(answers or {})
        self.asked: list[tuple[str, ...]] = []
        self.paths = set(paths) | (set() if no_wsl_file else {WSL_FOLDER + BS + "wsl.exe"})
        self.computer = setup.Computer(
            run=self.run,
            windows_build=lambda: build,
            free_bytes=lambda path: free,
            exists=lambda path: path in self.paths,
            policy={**POLICIES, **(policies or {})}.get,
            registered_systems=lambda: registered,
            system_folder=SYSTEM32,
            wsl_folder=WSL_FOLDER,
            environ=(
                {"LOCALAPPDATA": LOCAL, "USERPROFILE": PROFILE} if environ is None else environ
            ),
        )

    def run(self, command: tuple[str, ...]) -> "tuple[int, bytes] | None":
        self.asked.append(command)
        return self.answers[command]

    def results(self) -> dict[str, Any]:
        return {result.name: result for result in setup.checks(self.computer)}

    def status(self, name: str) -> str:
        return str(self.results()[name].status)


def test_a_ready_computer_is_ok_everywhere() -> None:
    invented = Invented()
    results = invented.results()
    assert {r.status for r in results.values()} == {setup.OK}, results
    assert setup.exit_status(list(results.values())) == setup.EXIT_OK


@pytest.mark.parametrize(
    "name, keywords, status",
    [
        ("Windows", {"build": 18363}, "not supported"),
        ("Free space", {"free": 3 * GIB}, "missing"),
        ("Free space", {"environ": {}}, "could not be checked"),
        ("User folder", {"environ": {}}, "could not be checked"),
        ("WSL", {"no_wsl_file": True}, "missing"),
        ("WSL", {"environ": {"WSL_UTF8": "1"}}, "not supported"),
        (
            "Administrator's rights",
            {"policies": {"TypeOfAdminApprovalMode": 2}},
            "not supported",
        ),
        ("Administrator's rights", {"policies": {"EnableLUA": 0}}, "not supported"),
        (
            "Administrator's rights",
            {"policies": {"ConsentPromptBehaviorAdmin": 0}},
            "not supported",
        ),
        (
            "Administrator's rights",
            {"policies": {"EnableLUA": 1, "ConsentPromptBehaviorAdmin": 5}},
            "ok",
        ),
    ],
)
def test_one_thing_wrong(name: str, keywords: dict[str, Any], status: str) -> None:
    assert Invented(**keywords).status(name) == status


@pytest.mark.parametrize("person", ["j\u00f6rg", "ren\u00e9", "a&b", "ends."])
def test_a_user_folder_install_refuses(person: str) -> None:
    profile = "C:" + BS + "Users" + BS + person
    environ = {"USERPROFILE": profile, "LOCALAPPDATA": profile + BS + "AppData" + BS + "Local"}
    assert Invented(environ=environ).status("User folder") == setup.UNSUPPORTED


@pytest.mark.parametrize(
    "profile, says",
    [
        (BS + BS + "server" + BS + "home", "network"),
        ("C:" + BS + "Users" + BS + "j\u00f6rg", "umlaut"),
        ("C:" + BS + "Users" + BS + "a" * 70, "too long"),
    ],
)
def test_why_a_user_folder_is_refused(profile: str, says: str) -> None:
    invented = Invented(environ={"USERPROFILE": profile, "LOCALAPPDATA": LOCAL})
    assert says in invented.results()["User folder"].text


@pytest.mark.parametrize(
    "answer, status",
    [
        (None, "could not be checked"),
        # Not installed: Windows' own message, in any language.
        ((1, utf16("Das Windows-Subsystem f\u00fcr Linux ist nicht installiert.")), "missing"),
        ((-1, b""), "missing"),
        ((0, utf16("WSL version: 1.2.5.0\n")), "missing"),
        ((0, utf16("WSL \u7248\u672c\uff1a 2.0.0.0\n", bom=True)), "ok"),
        ((0, utf16("no number here\n2.4.13\n")), "could not be checked"),
        ((0, b""), "could not be checked"),
        ((0, b"odd"), "could not be checked"),
        ((0, b"WSL version: 2.4.13.0\n"), "could not be checked"),  # not UTF-16
        ((0, b"\x00\xd8"), "could not be checked"),  # half a UTF-16 pair
    ],
)
def test_wsl(answer: "tuple[int, bytes] | None", status: str) -> None:
    assert Invented(answers={setup.WSL_VERSION: answer}).status("WSL") == status


def test_without_wsl_no_wsl_program_is_started() -> None:
    """Windows' own wsl.exe may be a placeholder that offers to install WSL."""
    invented = Invented(no_wsl_file=True)
    # The placeholder is there, the real one is not.
    invented.paths.add(SYSTEM32 + BS + "wsl.exe")
    results = invented.results()
    assert results["WSL"].status == setup.MISSING
    assert results["Linux systems"].status == setup.OK
    assert not [command for command in invented.asked if command[0] == "wsl.exe"]


def test_without_wsl_old_systems_cannot_be_told() -> None:
    invented = Invented(no_wsl_file=True, registered=1)
    assert invented.status("Linux systems") == setup.UNKNOWN


def test_wsl_without_any_linux_system_is_fine() -> None:
    # Seen on real WSL 3.0.5: exit 0 and no output.
    assert Invented(answers={setup.WSL_LIST: (0, b"")}).status("Linux systems") == setup.OK


def test_wsl_missing_says_how_to_install_it() -> None:
    text = Invented(no_wsl_file=True).results()["WSL"].text
    assert "wsl --install --no-distribution" in text and "restart" in text and "Ubuntu" in text


AGENT, RUNNER = setup.AGENT_SYSTEM, setup.RUNNER_SYSTEM


@pytest.mark.parametrize(
    "listed, folders, status, says",
    [
        (["Debian"], (), "ok", "None"),
        ([AGENT, RUNNER], (), "could not be checked", "Already there"),
        ([AGENT], (), "could not be checked", "half way"),
        ([RUNNER], (AGENT,), "not supported", "left over"),
        ([], (RUNNER,), "not supported", "left over"),
        ([AGENT, RUNNER], (AGENT, RUNNER), "could not be checked", "Already there"),
        ([AGENT.upper()], (), "not supported", "capitals"),
    ],
)
def test_linux_systems(listed: list[str], folders: tuple[str, ...], status: str, says: str) -> None:
    invented = Invented(
        registered=len(listed),
        answers={setup.WSL_LIST: (0, utf16("".join(n + "\r\n" for n in listed), bom=True))},
        paths=tuple(INSTANCES + BS + name for name in folders),
    )
    result = invented.results()["Linux systems"]
    assert (result.status, says in result.text) == (status, True), result


@pytest.mark.parametrize(
    "answer",
    [
        None,
        (1, utf16("Fehler")),
        (1, b""),
        (0, b"odd"),
        (0, b"airlock-agents-nodata\n"),  # not UTF-16
        (0, utf16("Es gibt keine Systeme.\r\n")),
    ],
)
def test_the_list_of_linux_systems_that_cannot_be_read(
    answer: "tuple[int, bytes] | None",
) -> None:
    invented = Invented(answers={setup.WSL_LIST: answer})
    assert invented.status("Linux systems") == setup.UNKNOWN


@pytest.mark.parametrize(
    "answer, status",
    [
        (None, "could not be checked"),
        ((1, ADMIN_GROUPS), "could not be checked"),
        ((0, b""), "could not be checked"),
        ((0, ADMIN_GROUPS.replace(b"S-1-5-32-544", b"S-1-5-32-545")), "not supported"),
        # A number that only starts like the administrators' one.
        ((0, ADMIN_GROUPS.replace(b"S-1-5-32-544", b"S-1-5-32-5440")), "not supported"),
        ((0, ADMIN_GROUPS.replace(b"S-1-16-8192", b"S-1-16-12288")), "could not be checked"),
    ],
)
def test_administrator(answer: "tuple[int, bytes] | None", status: str) -> None:
    invented = Invented(answers={setup.GROUPS: answer})
    assert invented.status("Administrator's rights") == status


@pytest.mark.parametrize(
    "answer, status",
    [
        ((0, b"200"), "ok"),
        ((0, b"301"), "ok"),
        ((0, b"404"), "ok"),  # a front page may say so
        ((0, b"503"), "could not be checked"),
        ((0, b"101"), "could not be checked"),
        ((0, b"407"), "missing"),
        ((6, b"000"), "missing"),
        ((7, b"000"), "missing"),
        ((60, b"000"), "missing"),
        ((28, b"000"), "could not be checked"),
        ((2, b""), "could not be checked"),
        ((0, b""), "could not be checked"),
        (None, "could not be checked"),
    ],
)
def test_an_address(answer: "tuple[int, bytes] | None", status: str) -> None:
    invented = Invented(answers={connect("https://cloud-images.ubuntu.com/"): answer})
    assert invented.status("The maker of the Linux image") == status


@pytest.mark.parametrize(
    "answer, status",
    [
        (b"200", "ok"),
        (b"301", "could not be checked"),
        (b"403", "could not be checked"),
        (b"404", "could not be checked"),
        (b"407", "missing"),
        (b"500", "could not be checked"),
    ],
)
def test_a_file_of_ubuntu(answer: bytes, status: str) -> None:
    address = setup.ADDRESSES[-1][1][0]
    assert address.startswith("http://") and address.endswith("/InRelease")
    invented = Invented(answers={connect(address): (0, answer)})
    assert invented.status("Ubuntu's packages") == status


def test_one_of_two_addresses_not_reached_is_named() -> None:
    invented = Invented(
        answers={
            connect(setup.ADDRESSES[-1][1][0]): (6, b"000"),
            connect(setup.ADDRESSES[-1][1][1]): None,
        }
    )
    result = invented.results()["Ubuntu's packages"]
    assert result.status == setup.MISSING
    assert result.text == (
        "Not reached: archive.ubuntu.com. Look at your network, proxy or security software."
    )


def test_running_agents_are_named() -> None:
    processes = PROCESSES + b'"Claude.exe","1","Console","1","1 K"\r\n"codex.exe","2","","1",""\r\n'
    result = Invented(answers={setup.PROCESSES: (0, processes)}).results()["Agent programs"]
    assert result.status == setup.CLOSE
    assert "Claude" in result.text and "Codex" in result.text
    assert setup.exit_status([result]) == setup.EXIT_IN_THE_WAY


@pytest.mark.parametrize("answer", [None, (1, PROCESSES), (0, b""), (0, b"INFORMATION: none\r\n")])
def test_a_list_of_programs_that_cannot_be_read(answer: "tuple[int, bytes] | None") -> None:
    assert Invented(answers={setup.PROCESSES: answer}).status("Agent programs") == setup.UNKNOWN


def test_a_check_that_fails_is_never_ok() -> None:
    invented = Invented()

    def broken(command: tuple[str, ...]) -> None:
        raise RuntimeError("invented")

    computer = setup.Computer(**{**vars(invented.computer), "run": broken})
    results = {r.name: r for r in setup.checks(computer)}
    for name in ("WSL", "Linux systems", "Agent programs", "GitHub"):
        assert results[name].status == setup.UNKNOWN


# --- what cannot be read is never ok ---


def unreadable(*_: object) -> Any:
    raise PermissionError("invented")


def ok_despite(computer: Any, touched: list[bool]) -> list[str]:
    """The checks that asked for the broken input and said ok all the same."""
    wrong = []
    results = setup.checks(computer)
    while True:
        touched.clear()
        result = next(results, None)
        if result is None:
            return wrong
        if touched and result.status == setup.OK:
            wrong.append(result.name)


@pytest.mark.parametrize(
    "field, no_wsl",
    [
        ("run", False),
        ("windows_build", False),
        ("free_bytes", False),
        ("exists", False),
        ("exists", True),
        ("policy", False),
        ("registered_systems", True),
    ],
)
def test_an_input_that_raises(field: str, no_wsl: bool) -> None:
    touched: list[bool] = []

    def broken(*_: object) -> Any:
        touched.append(True)
        unreadable()

    invented = Invented(no_wsl_file=no_wsl)
    computer = setup.Computer(**{**vars(invented.computer), field: broken})
    assert ok_despite(computer, touched) == []


@pytest.mark.parametrize("answer", [None, (1, b""), (0, b"nonsense"), (0, b"")])
@pytest.mark.parametrize("command", sorted(setup.LOOKS), ids=lambda c: f"{c[0]} {c[-1]}")
def test_a_command_without_a_clear_answer(
    command: tuple[str, ...], answer: "tuple[int, bytes] | None"
) -> None:
    if command == setup.WSL_LIST and answer == (0, b""):
        pytest.skip("that is how WSL says there is none")
    invented = Invented(answers={command: answer})
    touched: list[bool] = []

    def run(asked: tuple[str, ...]) -> "tuple[int, bytes] | None":
        if asked == command:
            touched.append(True)
        return invented.run(asked)

    computer = setup.Computer(**{**vars(invented.computer), "run": run})
    assert ok_despite(computer, touched) == []


@pytest.mark.parametrize("name", ["LOCALAPPDATA", "USERPROFILE"])
def test_a_variable_that_is_not_set(name: str) -> None:
    environ = {"LOCALAPPDATA": LOCAL, "USERPROFILE": PROFILE}
    del environ[name]
    results = Invented(environ=environ).results()
    assert results["User folder"].status == setup.UNKNOWN
    if name == "LOCALAPPDATA":
        assert results["Free space"].status == results["Linux systems"].status == setup.UNKNOWN


@pytest.mark.parametrize(
    "policies",
    [
        {"EnableLUA": None},
        {"ConsentPromptBehaviorAdmin": None},
        {"EnableLUA": 2},
        {"ConsentPromptBehaviorAdmin": 9},
        {"TypeOfAdminApprovalMode": 3},
    ],
)
def test_a_rule_that_is_missing_or_unknown(policies: dict[str, Any]) -> None:
    assert Invented(policies=policies).status("Administrator's rights") == setup.UNKNOWN


def test_a_window_without_a_known_level() -> None:
    groups = ADMIN_GROUPS.replace(b"S-1-16-8192", b"S-1-5-11")
    invented = Invented(answers={setup.GROUPS: (0, groups)})
    assert invented.status("Administrator's rights") == setup.UNKNOWN


@pytest.mark.parametrize("value", ["0", b"\x00", True, [1]])
def test_a_registry_value_of_another_type(value: object) -> None:
    with pytest.raises(ValueError):
        setup.as_number(value)
    assert setup.as_number(None) is None and setup.as_number(0) == 0


def test_a_place_that_may_not_be_looked_at_is_not_absent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert setup.path_exists(str(tmp_path))
    assert not setup.path_exists(str(tmp_path / "nothing"))
    monkeypatch.setattr(os, "stat", unreadable)
    with pytest.raises(PermissionError):
        setup.path_exists(str(tmp_path))


def test_half_a_list_of_programs() -> None:
    invented = Invented(answers={setup.PROCESSES: (0, PROCESSES + b'"claude.e\r\n')})
    assert invented.status("Agent programs") == setup.UNKNOWN


def test_exit_status() -> None:
    def status(*found: str) -> int:
        return int(setup.exit_status([setup.Result(s, "x", "y") for s in found]))

    assert status("ok") == setup.EXIT_OK == plan.EXIT_OK
    assert status("ok", "missing", "could not be checked") == plan.EXIT_REFUSED
    assert status("not supported") == setup.EXIT_IN_THE_WAY
    assert status("ok", "could not be checked") == setup.EXIT_NOT_CHECKED == plan.EXIT_USAGE


def test_a_32_bit_python_looks_at_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "maxsize", 2**31 - 1)
    monkeypatch.setattr(setup, "real_computer", lambda: pytest.fail("looked"))
    said: list[str] = []
    assert setup.main(["--check"], out=said.append) == setup.EXIT_NOT_CHECKED
    assert "32-bit" in said[0]


def test_without_check_nothing_is_looked_at() -> None:
    invented, said = Invented(), []
    assert setup.main([], invented.computer, said.append) == setup.EXIT_NOT_CHECKED
    assert "not built yet" in said[0] and invented.asked == []


def test_check_prints_one_line_for_each_result() -> None:
    said: list[str] = []
    assert setup.main(["--check"], Invented().computer, said.append) == setup.EXIT_OK
    assert sum(line.startswith("[ok] ") for line in said) == 11
    assert all(line.isascii() for line in said)
    # No path and no name of the person: the lines may be passed on.
    assert not any("example" in line for line in said)


# --- only looking commands ---

EVERY_LOOK = {
    ("wsl.exe", "--version"),
    ("wsl.exe", "--list", "--quiet"),
    ("whoami.exe", "/groups", "/fo", "csv", "/nh"),
    ("tasklist.exe", "/fo", "csv", "/nh"),
}


def test_the_list_of_commands_is_fixed() -> None:
    curls = {c for c in setup.LOOKS if c[0] == "curl.exe"}
    assert setup.LOOKS - curls == EVERY_LOOK
    assert {c[-1] for c in curls} == {a for _, group in setup.ADDRESSES for a in group}
    for command in curls:
        assert command[1:-1] == (
            "-q", "--head", "--silent", "--output", "NUL", "--write-out", "%{http_code}",
            "--connect-timeout", "10", "--max-time", "15", "--user-agent", "connection-check",
        )  # fmt: skip


def test_the_checks_ask_only_for_listed_commands() -> None:
    invented = Invented()
    invented.results()
    assert set(invented.asked) == setup.LOOKS


@pytest.mark.parametrize(
    "command",
    [
        ("wsl.exe", "--install", "--no-distribution"),
        ("wsl.exe", "--shutdown"),
        ("wsl.exe", "-d", "airlock-runner-offline", "--exec", "true"),
        ("powershell.exe", "-Command", "Get-Date"),
        ("curl.exe", "--output", "kit.whl", "https://github.com/"),
    ],
)
def test_another_command_is_never_started(
    command: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("started"))
    with pytest.raises(ValueError):
        setup.run_look(SYSTEM32, WSL_FOLDER, command)


def test_how_a_command_is_started(monkeypatch: pytest.MonkeyPatch) -> None:
    started: dict[str, Any] = {}

    def fake(argv: list[str], **keywords: Any) -> "subprocess.CompletedProcess[bytes]":
        started.update(keywords, argv=argv)
        return subprocess.CompletedProcess(argv, 0, b"out", b"")

    monkeypatch.setattr(subprocess, "run", fake)
    monkeypatch.setenv("WSL_UTF8", "1")
    monkeypatch.setenv("SSLKEYLOGFILE", "keys.txt")
    assert setup.run_look(SYSTEM32, WSL_FOLDER, setup.GROUPS) == (0, b"out")
    assert started["argv"][0] == SYSTEM32 + BS + "whoami.exe"
    assert setup.run_look(SYSTEM32, WSL_FOLDER, setup.WSL_LIST) == (0, b"out")
    assert started["argv"] == [WSL_FOLDER + BS + "wsl.exe", "--list", "--quiet"]
    assert started["timeout"] == setup.TIME_LIMIT and started["stdin"] == subprocess.DEVNULL
    assert started["cwd"] == SYSTEM32 and "shell" not in started
    assert not {"WSL_UTF8", "SSLKEYLOGFILE"} & set(started["env"])


@pytest.mark.parametrize("error", [subprocess.TimeoutExpired("x", 1), OSError("invented")])
def test_a_command_that_fails_to_run(error: Exception, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*a: object, **k: object) -> None:
        raise error

    monkeypatch.setattr(subprocess, "run", fail)
    assert setup.run_look(SYSTEM32, WSL_FOLDER, setup.WSL_VERSION) is None


# Everything the file may take from a module that can reach the computer. Anything else, such
# as os.replace, fails the test until it is added here by someone who looked at it.
MODULE_NAMES = {
    "os.environ",
    "os.environ.items",
    "os.stat",
    "shutil.disk_usage",
    "subprocess.CompletedProcess",
    "subprocess.DEVNULL",
    "subprocess.TimeoutExpired",
    "subprocess.run",
    "winreg.EnumKey",
    "winreg.HKEY_CURRENT_USER",
    "winreg.HKEY_LOCAL_MACHINE",
    "winreg.OpenKey",
    "winreg.QueryInfoKey",
    "winreg.QueryValueEx",
    "ctypes.create_unicode_buffer",
    "ctypes.windll",
    "ctypes.windll.kernel32",
    "ctypes.windll.kernel32.GetSystemDirectoryW",
    "sys.dont_write_bytecode",
    "sys.flags",
    "sys.flags.safe_path",
    "sys.getwindowsversion",
    "sys.maxsize",
    "sys.path",
    "sys.platform",
    "sys.stderr",
    "sys.stderr.write",
    "sys.version_info",
}
# Every other function or method the file calls.
PLAIN_CALLS = {
    # built in
    "OSError", "SystemExit", "ValueError", "all", "any", "bool", "frozenset", "getattr", "int",
    "isinstance", "len", "print", "range", "set", "sorted", "str", "sum",
    # the file's own
    "Computer", "Result", "_connect", "_has_wsl", "_instances_folder", "_listed_systems",
    "_reach", "as_number", "check", "check_address", "check_administrator",
    "check_agents", "check_space",
    "check_systems", "check_user_folder", "check_windows", "check_wsl", "checks",
    "computer.exists", "computer.free_bytes", "computer.policy", "computer.registered_systems",
    "computer.run", "computer.windows_build", "decode_wsl", "exit_status", "local_value",
    "main", "out", "parse_wsl_version", "type", "real_computer", "run_look",
    # the standard library's that only compute
    "argparse.ArgumentParser", "csv.reader", "dataclass", "re.compile", "re.findall",
    "re.fullmatch",
}  # fmt: skip
METHODS = {
    "add_argument", "append", "decode", "environ.get", "fullmatch", "get", "group", "isascii",
    "items", "join", "lower", "parse_args", "replace", "rstrip", "search", "split",
    "splitlines", "startswith", "strip", "endswith", "format", "upper",
}  # fmt: skip


def test_the_file_has_no_other_way_to_start_or_write() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    modules = ("os", "shutil", "subprocess", "winreg", "ctypes", "sys")
    used, calls, methods = set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            text = ast.unparse(node)
            # An attribute of what a call returned is looked at with the calls below.
            if text.split(".")[0] in modules and "(" not in text:
                used.add(text)
        if isinstance(node, ast.Call):
            text = ast.unparse(node.func)
            if text.split(".")[0] in modules:
                continue
            if text in PLAIN_CALLS or not isinstance(node.func, ast.Attribute):
                calls.add(text)
            else:
                methods.add(node.func.attr)
            if text == "getattr":
                assert ast.unparse(node.args[0]) == "subprocess"
    assert used <= MODULE_NAMES, used - MODULE_NAMES
    assert calls <= PLAIN_CALLS, calls - PLAIN_CALLS
    assert methods <= METHODS, methods - METHODS
    started = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    assert [ast.unparse(n.func) for n in started].count("subprocess.run") == 1


def test_standard_library_only() -> None:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            modules.add((node.module or "").split(".")[0])
    assert modules <= set(sys.stdlib_module_names) and "__future__" not in modules


# --- started as a file ---


def test_an_older_python_gets_a_sentence(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = SOURCE.read_text(encoding="utf-8")
    # Best effort: refuses syntax newer than this, such as `match` and `:=`.
    ast.parse(source, feature_version=(3, 7))
    monkeypatch.setattr(sys, "version_info", (3, 10, 4, "final", 0))
    with pytest.raises(SystemExit) as stopped:
        exec(compile(source, str(SOURCE), "exec"), {"__name__": "old"})
    assert stopped.value.code == setup.EXIT_NOT_CHECKED
    assert "needs Python 3.11 or later; this is Python 3.10" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [["-I"], []])
def test_a_file_beside_it_is_not_run(flags: list[str], tmp_path: Path) -> None:
    shutil.copy(SOURCE, tmp_path / "airlock_setup.py")
    (tmp_path / "argparse.py").write_text("raise SystemExit(99)\n", encoding="utf-8")
    done = subprocess.run(
        [sys.executable, *flags, str(tmp_path / "airlock_setup.py")],
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == setup.EXIT_NOT_CHECKED, done.stderr
    assert b"not built yet" in done.stdout


# --- the values that must agree with the kit ---


def test_the_ubuntu_release_is_the_one_ci_installs() -> None:
    trial = (ROOT / ".github" / "workflows" / "wsl-trial.yml").read_text(encoding="utf-8")
    releases = set(re.findall(r"/wsl/releases/([a-z]+)/", trial))
    assert releases == {setup.UBUNTU_RELEASE}


def test_the_values_are_the_kits() -> None:
    host = WindowsHost()
    assert (
        host.agent_distribution,
        host.runner_distribution,
    ) == (setup.AGENT_SYSTEM, setup.RUNNER_SYSTEM)
    template = tomllib.loads((ROOT / "templates" / "owner.toml").read_text(encoding="utf-8"))
    assert template["hosts"]["windows"]["agent_distribution"] == setup.AGENT_SYSTEM
    assert template["hosts"]["windows"]["runner_distribution"] == setup.RUNNER_SYSTEM
    assert setup.MIN_WSL_VERSION == windows_install.MIN_WSL_VERSION
    assert setup.WINDOWS_PATH.pattern == windows_install._WINDOWS_PATH.pattern
    assert setup.WINDOWS_PATH.flags == windows_install._WINDOWS_PATH.flags
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["requires-python"] == ">=3.11"


def test_the_instances_folder_is_the_kits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOCALAPPDATA", LOCAL)
    assert setup._instances_folder(Invented().computer) == cli.default_instances_dir()


@pytest.mark.parametrize(
    "data",
    [
        utf16("WSL version: 2.4.13.0\n"),
        utf16("WSL-Version: 2.0.0\r\n", bom=True),
        utf16("Version 10.0.26100.1\n"),
        utf16("none\n2.4.13\n"),
        b"odd",
        b"",
    ],
)
def test_wsl_output_is_read_as_the_kit_reads_it(data: bytes) -> None:
    assert setup.parse_wsl_version(data) == windows_install.parse_wsl_version(data)
    assert setup.decode_wsl(data) == windows._decode_wsl(data)


def test_the_addresses_are_the_ones_the_kits_ci_installs_from() -> None:
    # Whole host names compared as sets: never a part of an address.
    hosts = {urlsplit(address).hostname for _, group in setup.ADDRESSES for address in group}
    trial = (ROOT / ".github" / "workflows" / "wsl-trial.yml").read_text(encoding="utf-8")
    images = {urlsplit(url).hostname for url in re.findall(r"IMAGE_URL: (\S+)", trial)}
    # The trial's other images only try wsl.exe; the installation uses Ubuntu's.
    assert {"cloud-images.ubuntu.com"} <= images & hosts
    runner_ci = (ROOT / ".github" / "runner_ci.py").read_text(encoding="utf-8")
    registries = set(re.findall(r"\b([a-z.]+)/library/busybox", runner_ci))
    assert registries == {"docker.io"}
    assert {"registry-1.docker.io"} <= hosts
