"""The launch probe: can a user of a WSL instance start a Windows program? (docs/install-windows.md)

The probe is the host's own `%SystemRoot%\\System32\\whoami.exe`: harmless (it prints the user's
name) and present on every Windows. Before use it must be a PE file of at most MAX_PROBE_BYTES
with a valid Authenticode signature of Microsoft Corporation (checked by the host's own
PowerShell, called by its absolute path), and the bytes sent are the bytes that were checked.

It reaches the instance through standard input only (no drive is mounted for it): root makes a
private folder with `mktemp -d`, writes the file with `dd conv=excl`, and `sha256sum` inside must
give the same SHA-256. Then a fixed wrapper (WRAPPER, `python3 -I`) is started as the user with
`wsl.exe --exec` and starts the probe itself with execve (no shell, no PATH search). The folder is
removed afterwards.

The wrapper prints one JSON line of facts, and only those decide (judge); no message of WSL's
is read. Why each fact means what it does, in WSL's own source (github.com/microsoft/WSL,
src/linux/init; read at master 36f874d, the files and hashes in .github/wsl_source.json, which a
weekly job compares):
- mini_init registers the WSLInterop binfmt handler (interpreter /init, magic MZ) once for the
  whole VM, whatever an instance's wsl.conf says (main.cpp). So execve of a Windows program
  succeeds and runs /init.
- /init sends the start request to an interop server and waits ACCEPT_TIMEOUT (10 s) for Windows
  to connect back (binfmt.cpp); on that timeout it exits 1 (UtilAcceptVsock sets ETIMEDOUT and
  logs "accept4 failed 110", util.cpp; that line is shown to the owner, never judged).
- An instance's /init opens its channel to Windows only with interop on in wsl.conf, read at the
  instance's start; without that channel it drops a start request without an answer
  (config.cpp, ConfigHandleInteropMessage). A session gets WSL_INTEROP only with interop on
  (init.cpp). /init finds a server also without WSL_INTEROP, up the parent processes (util.cpp),
  so its absence alone proves nothing: the silent end after the wait is the evidence.
So a refusal is REFUSED_SILENT: the handler is WSL's (/init), WSL_INTEROP is absent, the program
ended with exit 1 and printed nothing, after at least MIN_REFUSAL_SECONDS. Or REFUSED_NOEXEC:
execve gave ENOEXEC and no binfmt handler for MZ is registered at all. A program that exited 0
or printed anything STARTED; WSL_INTEROP present is INTEROP_LIVE (interop on in this session,
even if this start timed out). Anything else is NOT_RUN: never a refusal.

Left open by this evidence: interop on in /init while a session's own interop flag is off, and a
Windows side that takes longer than 10 s to start the program, would also end silently. The
counter-test at install (interop on: STARTED) and the live test in CI (interop left on: never
ok) are the checks against that; docs/install-windows.md, known limits.
"""

from __future__ import annotations

import hashlib
import json
import re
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
# /init gives up waiting for the Windows side after ACCEPT_TIMEOUT, 10 s (binfmt.cpp), measured
# here inside the instance from the fork. A silent end that comes sooner is not that wait.
MIN_REFUSAL_SECONDS = 9.0
# The WSL version the probe's reasoning was last confirmed against: the live test in both states
# (.github/probe_states.py) passed on it. Kept equal to .github/wsl_source.json (a test checks).
CONFIRMED_WSL = (3, 0, 5)
# Linux's errno for "not an executable format" (asm-generic/errno-base.h).
LINUX_ENOEXEC = 8
# WSL's interop interpreter (main.cpp, BINFMT_REGISTER_STRING).
INTEROP_INTERPRETER = "/init"

STARTED = "started"
INTEROP_LIVE = "interop_live"
REFUSED_SILENT = "refused_silent"
REFUSED_NOEXEC = "refused_noexec"
NOT_RUN = "not_run"
REFUSED = (REFUSED_SILENT, REFUSED_NOEXEC)
FAILED = (STARTED, INTEROP_LIVE)

_SYSTEM_ROOT = re.compile(r"[A-Za-z]:\\[A-Za-z0-9_.-]{1,64}", re.ASCII)
_TEMP_DIR = re.compile(r"/tmp/airlock-probe\.[A-Za-z0-9]{10}", re.ASCII)

# Started as the user: `python3 -I -c WRAPPER <probe>`. Prints one JSON line: whether WSL_INTEROP
# is set; the binfmt_misc handlers for MZ (or named WSLInterop*), None if the folder cannot be
# listed; and its own start of the probe: the errno of a failed execve, or the exit status (None
# if killed), the bytes printed, whether they hold a backslash, the seconds from fork to exit.
WRAPPER = """\
import json, os, select, sys, time
path = sys.argv[1]
out = {"interop_env": "WSL_INTEROP" in os.environ}
base = "/proc/sys/fs/binfmt_misc"
try:
    names = sorted(n for n in os.listdir(base) if n not in ("register", "status"))
except OSError:
    names = None
handlers = None
if names is not None:
    handlers = []
    for name in names:
        try:
            with open(os.path.join(base, name), encoding="ascii", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            handlers.append({"name": name, "readable": False})
            continue
        fields = {}
        for line in lines[1:]:
            key, _, value = line.partition(" ")
            fields[key.rstrip(":")] = value
        magic = fields.get("magic", "").lower()
        mz = fields.get("offset", "0") == "0" and magic.startswith("4d5a")
        if name.startswith("WSLInterop") or mz:
            handlers.append({"name": name, "readable": True, "enabled": lines[:1] == ["enabled"],
                             "interpreter": fields.get("interpreter", ""),
                             "flags": fields.get("flags", ""), "magic": magic})
out["handlers"] = handlers
data_r, data_w = os.pipe()
err_r, err_w = os.pipe()
start = time.monotonic()
pid = os.fork()
if pid == 0:
    try:
        os.close(data_r)
        os.close(err_r)
        os.dup2(data_w, 1)
        null = os.open("/dev/null", os.O_RDONLY)
        os.dup2(null, 0)
        os.execv(path, [path])
    except OSError as error:
        os.write(err_w, str(error.errno).encode())
    os._exit(127)
os.close(data_w)
os.close(err_w)
failed = os.read(err_r, 32)
deadline = start + 60
size, head, status = 0, b"", None
if failed:
    os.waitpid(pid, 0)
    out["exec_errno"] = int(failed)
else:
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([data_r], [], [], left)[0]:
            break
        chunk = os.read(data_r, 65536)
        if not chunk:
            break
        size += len(chunk)
        head = (head + chunk)[:4096]
    while True:
        done, code = os.waitpid(pid, os.WNOHANG)
        if done:
            status = os.WEXITSTATUS(code) if os.WIFEXITED(code) else None
            break
        if time.monotonic() > deadline:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            break
        time.sleep(0.05)
    out.update(exit=status, stdout_bytes=size, named=b"\\\\" in head,
               seconds=round(time.monotonic() - start, 3))
print(json.dumps(out, sort_keys=True))
"""
_SIGNER = ", O=Microsoft Corporation,"

REASONS = {
    STARTED: "the Windows program started",
    INTEROP_LIVE: "WSL_INTEROP is set in the user's session: interop is on there",
    REFUSED_SILENT: "WSL's interpreter (/init) ran, WSL_INTEROP was absent, and the program ended"
    " silently with exit 1 after /init's wait for Windows: no channel to Windows",
    REFUSED_NOEXEC: "the kernel does not run Windows programs at all (ENOEXEC, no handler for MZ)",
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
    returncode: int | None = None  # the probe's own exit status, as the wrapper saw it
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


def facts(returncode: int, stdout: bytes) -> dict[str, object] | None:
    """The wrapper's JSON line, or None if it did not end normally with exactly one object."""
    if returncode != 0:
        return None
    try:
        found = json.loads(stdout.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def judge(found: dict[str, object]) -> tuple[str, str]:
    """The verdict on the wrapper's facts (the module's docstring says why)."""
    handlers = found.get("handlers")
    interop_env = found.get("interop_env")
    errno = found.get("exec_errno")
    exit_code, size, seconds = found.get("exit"), found.get("stdout_bytes"), found.get("seconds")
    if exit_code == 0 or (isinstance(size, int) and size > 0):
        if found.get("named") is True:
            return STARTED, REASONS[STARTED]
        return STARTED, "the Windows program ran (exit 0 or output) but printed no user name"
    if interop_env is True:
        return INTEROP_LIVE, REASONS[INTEROP_LIVE]
    if interop_env is not False or not isinstance(handlers, list):
        return NOT_RUN, "the binfmt handlers or the session's environment could not be read"
    if not all(isinstance(h, dict) and h.get("readable") is True for h in handlers):
        return NOT_RUN, "a binfmt handler for Windows programs could not be read"
    enabled = [h for h in handlers if h.get("enabled") is True]
    if errno is not None:
        if errno == LINUX_ENOEXEC and not enabled:
            return REFUSED_NOEXEC, REASONS[REFUSED_NOEXEC]
        return NOT_RUN, f"the probe could not be started (errno {errno})"
    if not enabled or any(h.get("interpreter") != INTEROP_INTERPRETER for h in enabled):
        return NOT_RUN, "the handler for Windows programs is not WSL's own (/init)"
    if exit_code != 1 or size != 0 or not isinstance(seconds, (int, float)):
        return NOT_RUN, f"the launch ended in a way the kit does not know (exit {exit_code})"
    if seconds < MIN_REFUSAL_SECONDS:
        return NOT_RUN, f"the silent end came after {seconds:.1f} s, sooner than /init's wait"
    return REFUSED_SILENT, REASONS[REFUSED_SILENT]


def classify(returncode: int, stdout: bytes) -> tuple[str, str, float, int | None]:
    """The verdict on one run of the wrapper, the seconds it measured (0 if none) and the
    probe's own exit status (None if it has none)."""
    found = facts(returncode, stdout)
    if found is None:
        return NOT_RUN, f"the probe's wrapper did not report (exit {returncode})", 0.0, None
    seconds, code = found.get("seconds"), found.get("exit")
    verdict, reason = judge(found)
    return (
        verdict,
        reason,
        float(seconds) if isinstance(seconds, (int, float)) else 0.0,
        code if isinstance(code, int) else None,
    )


def launch_argv(name: str, user: str, path: str) -> list[str]:
    """The wrapper started as `user` in instance `name`: it keeps the session's environment (env
    only sets PATH), and starts the probe with execve itself, so no shell can run it instead."""
    return [*wsl_exec(name, user), "python3", "-I", "-c", WRAPPER, path]


def launch(
    host: Host,
    name: str,
    user: str,
    probe: Probe,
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
        result = _place_and_start(host, name, user, probe, root, path)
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
) -> Launch:
    copy = host.run(root("dd", f"of={path}", "conv=excl", "status=none"), stdin=probe.data)
    if copy.returncode != 0:
        return Launch(NOT_RUN, "the probe could not be copied into the instance")
    if host.run(root("chmod", "0755", path.rsplit("/", 1)[0], path)).returncode != 0:
        return Launch(NOT_RUN, "the probe could not be made runnable")
    summed = host.run(root("sha256sum", path))
    if summed.returncode != 0 or summed.stdout != f"{probe.sha256}  {path}\n".encode():
        return Launch(NOT_RUN, "the probe in the instance is not the file that was checked")
    done = host.run(launch_argv(name, user, path), timeout=LAUNCH_TIMEOUT)
    if done.returncode == 127 and not done.stdout and not done.stderr:
        return Launch(NOT_RUN, "the launch did not end in time or could not start")
    verdict, reason, seconds, code = classify(done.returncode, done.stdout)
    # The stderr (where /init's log record appears) is for the owner's eyes only.
    return Launch(verdict, reason, code, seconds, tuple(error_tail(done.stderr)))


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
