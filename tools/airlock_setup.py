"""Look at a Windows computer: what is there, and what is missing, to install agent-airlock.

    python -I airlock_setup.py --check

One file, standard library only, started before the kit is installed, so it imports nothing from
the kit (tests/test_airlock_setup.py compares the values both need). It changes nothing: it writes
no file, starts no Linux system, asks for no administrator's rights and changes no setting. The
only programs it starts are the ones in LOOKS. Run by the owner, never by an agent.

It never starts the wsl.exe in Windows' own folder: on a Windows without WSL that one may only be
a placeholder that offers to install it. WSL itself lies in Program Files.

Exit status: 0 nothing is in the way, 1 something is missing or not supported, 2 something could
not be checked (or the check could not run).
"""

# The version comes first, and this whole file must parse on an older Python (3.7 or later), or
# the person sees a syntax error instead of the sentence: no `match`, no `:=`, no `from __future__`.
import sys

if sys.version_info < (3, 11):  # noqa: UP036
    sys.stderr.write(
        "This needs Python 3.11 or later; this is Python "
        + str(sys.version_info[0])
        + "."
        + str(sys.version_info[1])
        + ". Install a newer Python from python.org and start this file again.\n"
    )
    raise SystemExit(2)

# Started without -I, Python looks for modules in this file's folder first: in a download folder a
# file named like a standard module would run instead of it. And no __pycache__ is written.
if __name__ == "__main__":
    sys.dont_write_bytecode = True
    if not sys.flags.safe_path:
        del sys.path[0]

import argparse
import csv
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass

OK = "ok"
MISSING = "missing"
UNSUPPORTED = "not supported"
UNKNOWN = "could not be checked"
CLOSE = "please close"

EXIT_OK = 0
EXIT_IN_THE_WAY = 1
EXIT_NOT_CHECKED = 2

# The kit's values. The test compares each with the kit's own.
MIN_WSL_VERSION = (2, 0, 0)
_SYSTEM_NAME = re.compile(r"[A-Za-z0-9_.-]+", re.ASCII)
AGENT_SYSTEM = "airlock-agents-nodata"
RUNNER_SYSTEM = "airlock-runner-offline"
INSTANCES_BELOW_LOCALAPPDATA = "agent-airlock\\wsl"
# The Windows paths `install` accepts (hosts/windows_install._WINDOWS_PATH).
_SEGMENT = r"[A-Za-z0-9_()-](?:[A-Za-z0-9 _.()-]{0,62}[A-Za-z0-9_()-])?"
WINDOWS_PATH = re.compile(rf"[A-Za-z]:\\(?:{_SEGMENT}\\){{0,30}}{_SEGMENT}", re.ASCII)
_VERSION = re.compile(r"(?<![0-9.])([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,6})(?:\.[0-9]{1,6})?")

# Not the kit's: the first Windows that `wsl --install` runs on, and an estimate of the room for
# the image, the two Linux systems and what is installed in them. `install` checks neither.
MIN_WINDOWS_BUILD = 19041
NEEDED_GB = 10
# The release of the Ubuntu image the kit's CI installs from.
UBUNTU_RELEASE = "noble"

# Every address the installation needs later, by what it is for.
ADDRESSES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("GitHub", ("https://github.com/", "https://release-assets.githubusercontent.com/")),
    ("The maker of the Linux image", ("https://cloud-images.ubuntu.com/",)),
    ("The archive of the test image", ("https://registry-1.docker.io/", "https://auth.docker.io/")),
    (
        "Ubuntu's packages",
        # Files that installing needs: the servers' front pages refuse an unknown client name.
        (
            f"http://archive.ubuntu.com/ubuntu/dists/{UBUNTU_RELEASE}/InRelease",
            f"http://security.ubuntu.com/ubuntu/dists/{UBUNTU_RELEASE}-security/InRelease",
        ),
    ),
)
CLIENT_NAME = "connection-check"

# Programs of AI agents, by the name of their process. Not complete: one that runs inside node or
# python is not seen.
AGENT_PROGRAMS = {
    "aider.exe": "Aider",
    "chatgpt.exe": "ChatGPT",
    "claude.exe": "Claude (app or Claude Code)",
    "codex.exe": "Codex",
    "cursor.exe": "Cursor",
    "goose.exe": "Goose",
    "opencode.exe": "OpenCode",
    "windsurf.exe": "Windsurf",
}


def _connect(address: str) -> tuple[str, ...]:
    """Ask for the headers only, with Windows' own download program: -q (first) leaves out the
    user's curl settings, NUL keeps what comes back nowhere."""
    return (
        "curl.exe", "-q", "--head", "--silent", "--output", "NUL", "--write-out", "%{http_code}",
        "--connect-timeout", "10", "--max-time", "15", "--user-agent", CLIENT_NAME, address,
    )  # fmt: skip


WSL_VERSION = ("wsl.exe", "--version")
WSL_LIST = ("wsl.exe", "--list", "--quiet")
GROUPS = ("whoami.exe", "/groups", "/fo", "csv", "/nh")
PROCESSES = ("tasklist.exe", "/fo", "csv", "/nh")

# Every command this file can start. All of them only look.
LOOKS = frozenset(
    {WSL_VERSION, WSL_LIST, GROUPS, PROCESSES}
    | {_connect(address) for _, addresses in ADDRESSES for address in addresses}
)
TIME_LIMIT = 30


@dataclass(frozen=True)
class Result:
    status: str
    name: str
    text: str


@dataclass(frozen=True)
class Computer:
    """What the checks may ask of the computer. The tests put invented answers here."""

    # Exit status and output of one of LOOKS; None if it did not start or took too long.
    run: Callable[[tuple[str, ...]], "tuple[int, bytes] | None"]
    windows_build: Callable[[], int]
    free_bytes: Callable[[str], int]
    exists: Callable[[str], bool]
    # A value of Windows' rules for administrator's rights; None if it is not set.
    policy: Callable[[str], "int | None"]
    # How many Linux systems the registry lists for this account.
    registered_systems: Callable[[], int]
    system_folder: str
    wsl_folder: str
    environ: Mapping[str, str]


def run_look(
    system_folder: str, wsl_folder: str, command: tuple[str, ...]
) -> "tuple[int, bytes] | None":
    """Start one of LOOKS by its full path (wsl.exe from WSL's folder, the others from Windows'),
    without a window (so that nothing can wait for a key press) and without input."""
    if command not in LOOKS:
        raise ValueError("not one of the commands that only look")
    # WSL_UTF8 changes what wsl.exe prints; SSLKEYLOGFILE would make a connection write a file.
    environment = {
        key: value
        for key, value in os.environ.items()
        if key.upper() not in ("WSL_UTF8", "SSLKEYLOGFILE")
    }
    folder = wsl_folder if command[0] == "wsl.exe" else system_folder
    try:
        done = subprocess.run(
            [folder + "\\" + command[0], *command[1:]],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIME_LIMIT,
            check=False,
            cwd=system_folder,
            env=environment,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    return done.returncode, done.stdout


def path_exists(path: str) -> bool:
    """Whether something is there. Only "there is nothing" counts as no: a place that may not be
    looked at raises, so that no check takes it for absent."""
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True


def as_number(value: object) -> "int | None":
    """A registry value: None if it is not set, an error if it is not a number."""
    if value is None or type(value) is int:
        return value
    raise ValueError("not a number")


def real_computer() -> Computer:
    """This computer. Windows only."""
    if sys.platform != "win32":
        raise OSError("not Windows")
    import ctypes
    import winreg

    buffer = ctypes.create_unicode_buffer(260)
    if not 0 < ctypes.windll.kernel32.GetSystemDirectoryW(buffer, 260) < 260:
        raise OSError("Windows' own folder cannot be found")
    system_folder = buffer.value

    def local_value(key: str, name: str) -> object:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as opened:
            try:
                return winreg.QueryValueEx(opened, name)[0]
            except FileNotFoundError:
                return None

    def policy(name: str) -> "int | None":
        key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        return as_number(local_value(key, name))

    def registered_systems() -> int:
        key = r"Software\Microsoft\Windows\CurrentVersion\Lxss"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as opened:
                count = winreg.QueryInfoKey(opened)[0]
                # Each system is a key named {...}; WSL may keep other keys beside them.
                return sum(winreg.EnumKey(opened, i).startswith("{") for i in range(count))
        except FileNotFoundError:
            return 0

    program_files = local_value(r"SOFTWARE\Microsoft\Windows\CurrentVersion", "ProgramFilesDir")
    if not isinstance(program_files, str):
        raise OSError("the Program Files folder cannot be found")
    wsl_folder = program_files + "\\WSL"

    return Computer(
        run=lambda command: run_look(system_folder, wsl_folder, command),
        windows_build=lambda: sys.getwindowsversion().build,
        free_bytes=lambda path: shutil.disk_usage(path).free,
        exists=path_exists,
        policy=policy,
        registered_systems=registered_systems,
        system_folder=system_folder,
        wsl_folder=wsl_folder,
        environ=os.environ,
    )


def decode_wsl(data: bytes) -> "str | None":
    """wsl.exe prints UTF-16LE, in the user's language (hosts/windows._decode_wsl)."""
    if len(data) % 2:
        return None
    if data.startswith(b"\xff\xfe"):
        data = data[2:]
    try:
        text = data.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return text.replace("\ufeff", "").replace("\x00", "")


def parse_wsl_version(stdout: bytes) -> "tuple[int, int, int] | None":
    """The first dotted number of the first line: the words around it are in the user's
    language (hosts/windows_install.parse_wsl_version)."""
    text = decode_wsl(stdout)
    lines = text.strip().splitlines() if text is not None else []
    match = _VERSION.search(lines[0]) if lines else None
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _instances_folder(computer: Computer) -> "str | None":
    base = computer.environ.get("LOCALAPPDATA")
    return base.rstrip("\\") + "\\" + INSTANCES_BELOW_LOCALAPPDATA if base else None


def check_windows(computer: Computer) -> Result:
    build = computer.windows_build()
    if build < MIN_WINDOWS_BUILD:
        return Result(
            UNSUPPORTED,
            "Windows",
            f"Build {build} is too old for WSL 2 as the kit needs it; update Windows.",
        )
    return Result(OK, "Windows", f"Build {build}. Nothing to do.")


def check_space(computer: Computer) -> Result:
    base = computer.environ.get("LOCALAPPDATA")
    if not base:
        return Result(UNKNOWN, "Free space", "Windows does not say where your programs' data lies.")
    free = computer.free_bytes(base) // 1024**3
    if free < NEEDED_GB:
        return Result(
            MISSING,
            "Free space",
            f"{free} GB are free where the Linux systems would lie; make room until at least"
            f" {NEEDED_GB} GB are free (an estimate).",
        )
    return Result(OK, "Free space", f"{free} GB are free. Nothing to do.")


def check_user_folder(computer: Computer) -> Result:
    name = "User folder"
    folders = (computer.environ.get("USERPROFILE"), _instances_folder(computer))
    if not all(folders):
        return Result(UNKNOWN, name, "Windows does not say where your user folder is.")
    for folder in folders:
        if folder is not None and WINDOWS_PATH.fullmatch(folder) is None:
            if folder.startswith("\\\\"):
                why = "It lies on a network place"
            elif not folder.isascii():
                why = "Its name has an umlaut or an accent"
            else:
                why = "Its path has a special sign, is too long, or a part ends in a dot or space"
            return Result(
                UNSUPPORTED,
                name,
                f"{why}; `install` refuses that. See section 3 of the guide (--instances-dir).",
            )
    return Result(OK, name, "`install` accepts its name. Nothing to do.")


def _has_wsl(computer: Computer) -> bool:
    """The WSL of today. The older one that came with Windows lies elsewhere, and `install`
    refuses it."""
    return computer.exists(computer.wsl_folder + "\\wsl.exe")


INSTALL_WSL = (
    "No current WSL is here. Open PowerShell as administrator, run"
    " `wsl --install --no-distribution` and restart the computer. Keep `--no-distribution`:"
    " without it Windows also installs an Ubuntu, which weakens the separation. If you have an"
    " older WSL, run `wsl --update` instead."
)


def check_wsl(computer: Computer) -> Result:
    if computer.environ.get("WSL_UTF8") == "1":
        return Result(
            UNSUPPORTED,
            "WSL",
            "The variable WSL_UTF8 is set, and the kit cannot read WSL's answers with it;"
            " remove it.",
        )
    if not _has_wsl(computer):
        return Result(MISSING, "WSL", INSTALL_WSL)
    done = computer.run(WSL_VERSION)
    if done is None:
        return Result(UNKNOWN, "WSL", "`wsl --version` did not answer; try it yourself.")
    if done[0] != 0:
        return Result(MISSING, "WSL", INSTALL_WSL)
    found = parse_wsl_version(done[1])
    if found is None:
        return Result(UNKNOWN, "WSL", "Its version cannot be read; try `wsl --version`.")
    version = "{}.{}.{}".format(*found)
    if found < MIN_WSL_VERSION:
        return Result(MISSING, "WSL", f"Version {version} is too old; run `wsl --update`.")
    return Result(OK, "WSL", f"Version {version}. Nothing to do.")


def _listed_systems(computer: Computer) -> "set[str] | None":
    """The names of the Linux systems, or None if they cannot be told. Without WSL there is no
    list to ask for; the registry says then whether there is any."""
    if not _has_wsl(computer):
        return set() if computer.registered_systems() == 0 else None
    done = computer.run(WSL_LIST)
    text = decode_wsl(done[1]) if done is not None and done[0] == 0 else None
    if text is None:
        return None
    names = {line.strip() for line in text.splitlines() if line.strip()}
    # A line that cannot be a system's name: this is not a list of names.
    return names if all(_SYSTEM_NAME.fullmatch(name) for name in names) else None


def check_systems(computer: Computer) -> Result:
    """The kit's two Linux systems, from the list of names and from their folders: starting one
    to look inside would change the computer's state."""
    name = "Linux systems"
    folder = _instances_folder(computer)
    if folder is None:
        return Result(UNKNOWN, name, "Windows does not say where your programs' data lies.")
    listed = _listed_systems(computer)
    if listed is None:
        return Result(UNKNOWN, name, "The list of Linux systems cannot be read; is WSL there?")
    lowered = {entry.lower() for entry in listed}
    wanted = (AGENT_SYSTEM, RUNNER_SYSTEM)
    for system in wanted:
        if system not in listed and system in lowered:
            return Result(
                UNSUPPORTED,
                name,
                f"One named like {system}, in other capitals, is there; `install` refuses that.",
            )
        if system not in lowered and computer.exists(folder + "\\" + system):
            return Result(
                UNSUPPORTED,
                name,
                f"A folder for {system} is left over without its system, as after a stopped"
                " installation; `install` refuses it (see section 7 of the guide).",
            )
    there = [system for system in wanted if system in listed]
    if not there:
        return Result(OK, name, "None with the kit's names. Nothing to do.")
    which = " and ".join(there)
    half = (
        ""
        if len(there) == len(wanted)
        else " Only one of the two is there: an installation may have stopped half way."
    )
    return Result(
        UNKNOWN,
        name,
        f"Already there: {which}.{half} This check does not start it to look inside; run"
        " `airlock doctor` from the kit, or see section 6 of the guide. Remove nothing that"
        " holds your records.",
    )


def check_administrator(computer: Computer) -> Result:
    """Whether Windows asks before administrator's rights are used, and this account answers.
    Only the numbers of the groups are read: their names are in the user's language."""
    name = "Administrator's rights"
    done = computer.run(GROUPS)
    text = done[1].decode("ascii", "replace") if done is not None and done[0] == 0 else ""
    groups = set(re.findall(r"S-1(?:-[0-9]+)+", text))
    if "S-1-1-0" not in groups:  # "Everyone": every account has it
        return Result(UNKNOWN, name, "The groups of your account cannot be read.")
    if "S-1-5-32-544" not in groups:
        return Result(
            UNSUPPORTED,
            name,
            "Another account would have to confirm them: not supported yet. Do not install.",
        )
    enabled = computer.policy("EnableLUA")
    asks = computer.policy("ConsentPromptBehaviorAdmin")
    if enabled == 0 or asks == 0:
        return Result(
            UNSUPPORTED,
            name,
            "Windows does not ask before they are used, so any program of yours could change the"
            " kit's protected files. Turn Windows' question (User Account Control) on.",
        )
    if groups & {"S-1-16-12288", "S-1-16-16384"}:
        return Result(
            UNKNOWN,
            name,
            "This window already has administrator's rights; start the check again from an"
            " ordinary window.",
        )
    if not groups & {"S-1-16-8192", "S-1-16-8448"}:  # an ordinary window's level
        return Result(UNKNOWN, name, "The rights of this window cannot be read.")
    # Absent is how "Administrator protection" is off; it is not on every Windows.
    mode = computer.policy("TypeOfAdminApprovalMode")
    if mode == 2:
        return Result(
            UNSUPPORTED,
            name,
            'Windows\' "Administrator protection" is on, which uses another account: not'
            " supported yet.",
        )
    if enabled != 1 or asks not in (1, 2, 3, 4, 5) or mode not in (None, 1):
        return Result(UNKNOWN, name, "Windows' rules for these rights cannot be read.")
    return Result(OK, name, "Your own account confirms them. Nothing to do.")


def _reach(computer: Computer, address: str) -> str:
    done = computer.run(_connect(address))
    if done is None:
        return UNKNOWN
    code, answer = done
    if code in (5, 6, 7, 35, 52, 56, 60):  # no name, no connection, no trusted connection
        return MISSING
    if code != 0 or not re.fullmatch(rb"[1-5][0-9]{2}", answer):
        return UNKNOWN
    if answer == b"407":  # a proxy wants a sign-in
        return MISSING
    # A file that is there answers 2xx. A front page, asked over a checked connection, may also
    # send elsewhere or refuse; that server was reached.
    good = (b"2", b"3", b"4") if address.startswith("https://") else (b"2",)
    return OK if answer[:1] in good else UNKNOWN


def check_address(computer: Computer, name: str, addresses: tuple[str, ...]) -> Result:
    found = {address.split("/")[2]: _reach(computer, address) for address in addresses}
    for status, text in (
        (MISSING, "Not reached: {}. Look at your network, proxy or security software."),
        (UNKNOWN, "No clear answer from {}; a filter may refuse it, or try again later."),
    ):
        hosts = [host for host, reached in found.items() if reached == status]
        if hosts:
            return Result(status, name, text.format(", ".join(hosts)))
    return Result(OK, name, "Reached. Nothing to do.")


def check_agents(computer: Computer) -> Result:
    name = "Agent programs"
    done = computer.run(PROCESSES)
    text = done[1].decode("ascii", "replace") if done is not None and done[0] == 0 else ""
    rows = [row for row in csv.reader(text.splitlines()) if row]
    running = {row[0].lower() for row in rows}
    whole = all(len(row) == 5 for row in rows)  # name, number, session, its number, memory
    if not whole or not any(process.endswith(".exe") for process in running):
        return Result(UNKNOWN, name, "The list of running programs cannot be read.")
    found = sorted({label for process, label in AGENT_PROGRAMS.items() if process in running})
    if found:
        return Result(
            CLOSE,
            name,
            f"Running: {', '.join(found)}. Close them before you install; this check closes"
            " nothing.",
        )
    return Result(
        OK,
        name,
        "None of the known ones is running; one inside node or python is not seen.",
    )


def checks(computer: Computer) -> Iterator[Result]:
    """One result after the other. A check that fails says so; it never counts as ok."""
    planned: list[tuple[str, Callable[[], Result]]] = [
        ("Windows", lambda: check_windows(computer)),
        ("Free space", lambda: check_space(computer)),
        ("User folder", lambda: check_user_folder(computer)),
        ("WSL", lambda: check_wsl(computer)),
        ("Linux systems", lambda: check_systems(computer)),
        ("Administrator's rights", lambda: check_administrator(computer)),
    ]
    planned += [
        (name, lambda n=name, a=addresses: check_address(computer, n, a))
        for name, addresses in ADDRESSES
    ]
    planned.append(("Agent programs", lambda: check_agents(computer)))
    for name, check in planned:
        try:
            yield check()
        except Exception:
            yield Result(UNKNOWN, name, "The check itself failed.")


def exit_status(results: "list[Result]") -> int:
    statuses = {result.status for result in results}
    if statuses & {MISSING, UNSUPPORTED, CLOSE}:
        return EXIT_IN_THE_WAY
    if UNKNOWN in statuses:
        return EXIT_NOT_CHECKED
    return EXIT_OK


CONCLUSIONS = {
    EXIT_OK: "Nothing is in the way of what was looked at.",
    EXIT_IN_THE_WAY: "Something is in the way: see the lines that are not ok.",
    EXIT_NOT_CHECKED: "Nothing was found in the way, but not everything could be checked.",
}


def main(
    argv: "list[str] | None" = None,
    computer: "Computer | None" = None,
    out: Callable[[str], None] = print,
) -> int:
    parser = argparse.ArgumentParser(
        prog="airlock_setup.py", description="Look at this computer before installing."
    )
    parser.add_argument("--check", action="store_true", help="look only; change nothing")
    if not parser.parse_args(argv).check:
        out(
            "The guided installation is not built yet. To look at this computer without"
            " changing it, start: python -I airlock_setup.py --check"
        )
        return EXIT_NOT_CHECKED
    if computer is None:
        if sys.platform != "win32":
            out("not supported: this looks at a Windows computer only.")
            return EXIT_IN_THE_WAY
        if sys.maxsize < 2**32:  # Windows shows a 32-bit program other folders
            out(
                "could not be checked: this is a 32-bit Python. Install the 64-bit one from"
                " python.org (WSL 2 needs a 64-bit Windows too)."
            )
            return EXIT_NOT_CHECKED
        try:
            computer = real_computer()
        except OSError:
            out("could not be checked: Windows' own folder cannot be found.")
            return EXIT_NOT_CHECKED
    out("Looking at this computer. Nothing is changed. This can take a few minutes.")
    results = []
    for result in checks(computer):
        results.append(result)
        out(f"[{result.status}] {result.name}: {result.text}")
    status = exit_status(results)
    out(CONCLUSIONS[status])
    out("Not looked at: whether the processor's virtualization is on, and whether downloads work.")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
