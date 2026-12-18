"""The launch probe: can a user of a WSL instance start a Windows program? (docs/install-windows.md)

The probe is the host's own `%SystemRoot%\\System32\\whoami.exe`: harmless (it prints the user's
name) and present on every Windows. Before use it must be a PE file of at most MAX_PROBE_BYTES
with a valid Authenticode signature of Microsoft Corporation (checked by the host's own
PowerShell, called by its absolute path), and the bytes sent are the bytes that were checked.

It reaches the instance through standard input only (no drive is mounted for it): root makes a
private folder with `mktemp -d`, writes the file with `dd conv=excl`, and `sha256sum` inside must
give the same SHA-256. Then the user starts it with `wsl.exe --exec <file>` (no `env` in between:
glibc's execvp would run a file without a binfmt handler as a shell script). The folder is
removed afterwards.

How a launch ended, as observed on real WSL 2 (WSL 3.0.5, kernel 6.18, GitHub's windows-latest):
- interop off (wsl.conf `[interop] enabled = false`): exit 1, nothing on stdout, and on stderr
  `<3>WSL (<pid> - ) ERROR: UtilAcceptVsock:<line>: accept4 failed 110`. The kernel's WSLInterop
  binfmt handler stays enabled, so `/init` runs as the interpreter and waits for the Windows side,
  which never connects (110: ETIMEDOUT). That is the refusal (REFUSED_VSOCK). The line is a
  log record of WSL's own /init on the Linux side (ASCII, never translated; not wsl.exe's
  UTF-16 output), read only for its fixed shape and the errno number in it, and only if the
  launch took at least MIN_REFUSAL_SECONDS (the wait that ends in that timeout). Exit code 1
  alone cannot tell it apart: a failing program or exec ends the same way, so the record is the
  only evidence WSL gives.
- no binfmt handler at all would end in ENOEXEC, which WSL reports only as prose that the
  language may change: it is not read, and such a launch is NOT_RUN.
- interop on: whoami.exe prints `<machine>\\<user>` and exits 0 (STARTED); the counter-test at
  install observes this in the new agent instance before its wsl.conf is written.
Anything else (a timeout, a missing or changed file, another error) is NOT_RUN: never a refusal.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from agent_airlock.hosts import windows
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.plan import error_tail
from agent_airlock.hosts.windows import wsl_exec

WSL = "wsl.exe"
PROBE_NAME = "whoami.exe"
MAX_PROBE_BYTES = 1024 * 1024
LAUNCH_TIMEOUT = 120
# Written by install in the agent instance: the counter-test's result (root's, mode 0644).
RECORD_PATH = windows.RECORD_PATH
# /init gives up waiting for the Windows side after a fixed time (observed: 10 s). A refusal
# that comes sooner is not that timeout and is not trusted.
MIN_REFUSAL_SECONDS = 5.0
# The clock that times a launch (tests replace it).
CLOCK: Callable[[], float] = time.monotonic

STARTED = "started"
REFUSED_VSOCK = "refused_vsock"
NOT_RUN = "not_run"
REFUSED = (REFUSED_VSOCK,)

_SYSTEM_ROOT = re.compile(r"[A-Za-z]:\\[A-Za-z0-9_.-]{1,64}", re.ASCII)
_TEMP_DIR = re.compile(r"/tmp/airlock-probe\.[A-Za-z0-9]{10}", re.ASCII)
# The whole stderr: one WSL log record, level 3, from /init, with errno 110.
_VSOCK = re.compile(
    rb"<3>WSL \([0-9]{1,10} - [^)\r\n]{0,64}\) "
    rb"ERROR: UtilAcceptVsock:[0-9]{1,6}: accept4 failed 110\r?\n?"
)
_SIGNER = ", O=Microsoft Corporation,"

REASONS = {
    STARTED: "the Windows program started",
    REFUSED_VSOCK: "WSL's interop interpreter ran but the Windows side never answered"
    " (UtilAcceptVsock: accept4 failed 110)",
}


@dataclass(frozen=True)
class Probe:
    source: str  # the path on the host it was read from
    data: bytes
    sha256: str


@dataclass(frozen=True)
class Launch:
    verdict: str  # STARTED, REFUSED_VSOCK or NOT_RUN
    reason: str  # a fixed text of the kit
    returncode: int | None = None
    seconds: float = 0.0
    stderr_tail: tuple[str, ...] = ()  # printable ASCII, for the owner's eyes only


def probe_source(environ: Mapping[str, str]) -> str | None:
    root = environ.get("SystemRoot", "")
    if _SYSTEM_ROOT.fullmatch(root) is None:
        return None
    return f"{root}\\System32\\{PROBE_NAME}"


def _powershell(environ: Mapping[str, str]) -> str | None:
    root = environ.get("SystemRoot", "")
    if _SYSTEM_ROOT.fullmatch(root) is None:
        return None
    return f"{root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def signature_argv(powershell: str, path: str) -> list[str]:
    """Prints `<Status>|<signer subject>` of the file's Authenticode signature (embedded or
    catalog). Neither path holds a quote: SystemRoot allows none.

    The security module is imported by its absolute path next to powershell.exe, never found
    through PSModulePath: started from PowerShell 7, Windows PowerShell inherits PowerShell 7's
    PSModulePath and cannot load it (observed on GitHub's windows-latest:
    CouldNotAutoloadMatchingModule), and a module planted on that path could answer instead."""
    module = (
        powershell.rsplit("\\", 1)[0]
        + "\\Modules\\Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1"
    )
    script = (
        f"Import-Module -Name '{module}'; "
        f"$s = Microsoft.PowerShell.Security\\Get-AuthenticodeSignature -LiteralPath '{path}'; "
        "[string]$s.Status + '|' + [string]$s.SignerCertificate.Subject"
    )
    return [powershell, "-NoProfile", "-NonInteractive", "-Command", script]


def is_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    offset = int.from_bytes(data[0x3C:0x40], "little")
    return data[offset : offset + 4] == b"PE\x00\x00"


def load_probe(host: Host, environ: Mapping[str, str]) -> Probe | str:
    """The verified probe, or a fixed text saying why there is none."""
    source, powershell = probe_source(environ), _powershell(environ)
    if source is None or powershell is None:
        return "SystemRoot is not set to a plain folder"
    data = host.read_bytes(source, MAX_PROBE_BYTES)
    if data is None:
        return f"{PROBE_NAME} cannot be read (or is larger than {MAX_PROBE_BYTES} bytes)"
    if not is_pe(data):
        return f"{PROBE_NAME} is not a Windows program"
    done = host.run(signature_argv(powershell, source))
    try:
        status, _, subject = done.stdout.decode("ascii").strip().partition("|")
    except UnicodeDecodeError:
        return f"the signature of {PROBE_NAME} cannot be read"
    if done.returncode != 0 or status != "Valid" or _SIGNER not in subject + ",":
        return f"{PROBE_NAME} is not validly signed by Microsoft Corporation"
    again = host.read_bytes(source, MAX_PROBE_BYTES)
    if again != data:
        return f"{PROBE_NAME} changed while it was checked"
    return Probe(source, data, hashlib.sha256(data).hexdigest())


def classify(returncode: int, stdout: bytes, stderr: bytes) -> tuple[str, str]:
    if returncode == 0 and b"\\" in stdout:
        return STARTED, REASONS[STARTED]
    if returncode == 0:
        return STARTED, "the Windows program ran (exit 0) but printed no user name"
    if returncode == 1 and stdout == b"" and _VSOCK.fullmatch(stderr):
        return REFUSED_VSOCK, REASONS[REFUSED_VSOCK]
    return NOT_RUN, f"the launch ended in a way the kit does not know (exit {returncode})"


def launch(
    host: Host,
    name: str,
    user: str,
    probe: Probe,
    clock: Callable[[], float] | None = None,
) -> tuple[Launch, bool]:
    """Place the probe in instance `name`, start it as `user`, remove it. Returns how the launch
    ended and whether the probe's folder was removed again (True if none was made)."""

    def root(*command: str) -> list[str]:
        return [*wsl_exec(name, "root"), *command]

    made = host.run(root("mktemp", "-d", "/tmp/airlock-probe.XXXXXXXXXX"))
    folder = made.stdout.decode("ascii", "replace").strip()
    if made.returncode != 0 or _TEMP_DIR.fullmatch(folder) is None:
        return Launch(NOT_RUN, "no private folder for the probe could be made"), True
    path = f"{folder}/{PROBE_NAME}"
    try:
        result = _place_and_start(host, name, user, probe, root, path, clock or CLOCK)
    finally:
        removed = host.run(root("rm", "-rf", "--", folder)).returncode == 0
    return result, removed


def _place_and_start(
    host: Host,
    name: str,
    user: str,
    probe: Probe,
    root: Callable[..., list[str]],
    path: str,
    clock: Callable[[], float],
) -> Launch:
    copy = host.run(root("dd", f"of={path}", "conv=excl", "status=none"), stdin=probe.data)
    if copy.returncode != 0:
        return Launch(NOT_RUN, "the probe could not be copied into the instance")
    if host.run(root("chmod", "0755", path.rsplit("/", 1)[0], path)).returncode != 0:
        return Launch(NOT_RUN, "the probe could not be made runnable")
    summed = host.run(root("sha256sum", path))
    if summed.returncode != 0 or summed.stdout != f"{probe.sha256}  {path}\n".encode():
        return Launch(NOT_RUN, "the probe in the instance is not the file that was checked")
    start = clock()
    done = host.run([WSL, "-d", name, "-u", user, "--exec", path], timeout=LAUNCH_TIMEOUT)
    seconds = clock() - start
    if done.returncode == 127 and not done.stdout and not done.stderr:
        return Launch(NOT_RUN, "the launch did not end in time or could not start", None, seconds)
    verdict, reason = classify(done.returncode, done.stdout, done.stderr)
    if verdict == REFUSED_VSOCK and seconds < MIN_REFUSAL_SECONDS:
        verdict, reason = NOT_RUN, "the refusal came sooner than /init's wait for Windows"
    return Launch(verdict, reason, done.returncode, seconds, tuple(error_tail(done.stderr)))


def record(verdict: str, probe: Probe) -> bytes:
    """What install writes to RECORD_PATH after the counter-test."""
    return f"counter_test {verdict} sha256={probe.sha256}\n".encode("ascii")


def read_record(text: bytes) -> tuple[str, str] | None:
    """(verdict, sha256) of a record, or None if it is not one."""
    match = re.fullmatch(rb"counter_test ([a-z_]{1,32}) sha256=([0-9a-f]{64})\n", text)
    if match is None:
        return None
    return match.group(1).decode(), match.group(2).decode()


def describe(found: Launch) -> str:
    """One informational line about a launch, for the owner (not a check)."""
    code = "none" if found.returncode is None else str(found.returncode)
    return f"launch probe: {found.verdict}, exit {code} after {found.seconds:.0f} s"
