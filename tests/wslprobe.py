"""The launch probe and the drive attempts as real WSL 2 answered them (WSL 3.0.5, kernel 6.18,
GitHub's windows-latest): a simulated Windows side (whoami.exe, PowerShell's signature check)
and the probe's part of one instance. Invented data only."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from fakehost import ok

from agent_airlock.hosts import windows_probe as wp
from agent_airlock.hosts import windows_selftest as ws
from agent_airlock.hosts.windows import CommandResult

ENVIRON = {"SystemRoot": "C:\\Windows"}
PROBE_SRC = "C:\\Windows\\System32\\whoami.exe"
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
# A minimal PE header (e_lfanew at 0x3c points to "PE\0\0") and invented bytes.
PROBE_DATA = b"MZ" + b"\0" * 58 + (64).to_bytes(4, "little") + b"PE\0\0" + b"invented program"
PROBE_SHA = hashlib.sha256(PROBE_DATA).hexdigest()
SIGNED = ok(b"Valid|CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, C=US\r\n")
FOLDER = "/tmp/airlock-probe.AbCdEfGhIj"
PROBE_PATH = f"{FOLDER}/{wp.PROBE_NAME}"
# Observed with interop off: exit 1, nothing on stdout, this on stderr.
VSOCK_ERROR = CommandResult(
    1, b"", b"<3>WSL (137 - ) ERROR: UtilAcceptVsock:281: accept4 failed 110\n"
)
STARTED = ok(b"lab-pc\\alice\r\n")
SIGNATURE_ARGV = tuple(wp.signature_argv(POWERSHELL, PROBE_SRC))
# How long a launch takes, as observed: a start 1 s, the refusal 10 s (/init's wait for the
# Windows side). The kit's clock follows the simulated launches.
TIME = [0.0]
wp.CLOCK = lambda: TIME[0]


@dataclass
class ProbeInstance:
    """The probe's part of one instance. Interop is on until wsl.conf switches it off and the
    instance restarts (`restart`)."""

    interop_on: bool = True
    files: dict[str, bytes] = field(default_factory=dict)
    folders: set[str] = field(default_factory=set)
    launch: CommandResult | None = None  # overrides the answer of the launch
    drives: CommandResult = field(default_factory=lambda: ok(b"none\n"))
    # The agent user's write attempt in /mnt/wsl. Real WSL mounts it in every instance (a tmpfs,
    # read-write); whether the agent user may write there is shown by CI. Here: absent.
    shared: CommandResult = field(default_factory=lambda: ok(b"absent\n"))
    rm_code: int = 0
    other_hash: bool = False  # sha256sum in the instance shows another file
    log: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)

    def restart(self, wsl_conf: bytes) -> None:
        if b"[interop]\nenabled = false\n" in wsl_conf:
            self.interop_on = False

    def handle(self, user: str, cmd: tuple[str, ...], stdin: bytes | None) -> CommandResult | None:
        if cmd == ("mktemp", "-d", "/tmp/airlock-probe.XXXXXXXXXX"):
            assert user == "root"
            self.folders.add(FOLDER)
            return ok(f"{FOLDER}\n".encode())
        if cmd[:1] == ("dd",) and cmd[1].startswith("of="):
            path = cmd[1].removeprefix("of=")
            if not (path.startswith(FOLDER + "/") or path == wp.RECORD_PATH):
                return None
            assert user == "root" and cmd[2:] == ("conv=excl", "status=none") and stdin
            if path in self.files or (path != wp.RECORD_PATH and FOLDER not in self.folders):
                return CommandResult(1, b"", b"dd: failed to open\n")
            self.files[path] = stdin
            return ok()
        if cmd == ("chmod", "0755", FOLDER, PROBE_PATH):
            assert user == "root"
            return ok() if PROBE_PATH in self.files else CommandResult(1, b"", b"")
        if cmd == ("sha256sum", PROBE_PATH):
            if PROBE_PATH not in self.files:
                return CommandResult(1, b"", b"")
            digest = (
                "0" * 64 if self.other_hash else hashlib.sha256(self.files[PROBE_PATH]).hexdigest()
            )
            return ok(f"{digest}  {PROBE_PATH}\n".encode())
        if cmd == ("rm", "-rf", "--", FOLDER):
            assert user == "root"
            if self.rm_code:
                return CommandResult(self.rm_code, b"", b"")
            self.folders.discard(FOLDER)
            self.files.pop(PROBE_PATH, None)
            return ok()
        if cmd == ("cat", wp.RECORD_PATH):
            data = self.files.get(wp.RECORD_PATH)
            return ok(data) if data is not None else CommandResult(1, b"", b"")
        if cmd == ("sh", "-c", ws.DRIVES_SCRIPT):
            return self.drives
        if cmd == ("sh", "-c", ws.SHARED_SCRIPT):
            return self.shared
        if cmd[0] in ("chown", "chmod") and cmd[-1] == wp.RECORD_PATH:
            return ok() if wp.RECORD_PATH in self.files else CommandResult(1, b"", b"")
        return None

    def start(self, user: str, path: str) -> CommandResult:
        self.log.append((user, ("launch", path)))
        if self.launch is not None:
            answer = self.launch
        elif self.files.get(path) != PROBE_DATA:
            answer = CommandResult(1, b"", b"execvpe failed: No such file or directory\n")
        else:
            answer = STARTED if self.interop_on else VSOCK_ERROR
        TIME[0] += 10.0 if answer == VSOCK_ERROR else 1.0
        return answer


def windows_side(argv: tuple[str, ...], _stdin: bytes | None) -> CommandResult | None:
    """PowerShell's answer for the probe's signature."""
    if argv == SIGNATURE_ARGV:
        return SIGNED
    return None


def launch_argv(argv: tuple[str, ...]) -> tuple[str, str, str] | None:
    """(instance, user, path) of a launch: wsl.exe --exec <file>, with no env in between."""
    if len(argv) == 7 and argv[:2] == ("wsl.exe", "-d") and argv[3] == "-u" and argv[5] == "--exec":
        return argv[2], argv[4], argv[6]
    return None
