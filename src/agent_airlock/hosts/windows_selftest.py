"""`selftest` for a Windows host: the agent instance's part. Run by the owner.

The agent instance checks run here, from Windows. Everything about the runner (doctor of the
runner host, the runner's limits, the container, gate and ledger checks) runs inside the runner
instance, where the kit is: the launcher forwards `selftest` there (`runner_selftest`). Every
command inside an instance is started with `--exec`: no shell of the instance reads it, and the
only shell scripts run are fixed texts of this module.

The checks attempt what they rule out: the agent user tries to list every drive folder and to
write into /mnt/wsl (the folder all instances share), and the agent user and the runner user
each try to start a Windows program (hosts/windows_probe.py). A check is ok only on positive
evidence that the attempt was refused; an attempt that could not be made is not_run. The
counter-test that install ran before the agent instance was locked down shows that the same
launch does start where interop is on, so a refusal here means something.

The agent instance's own hardening (hosts/agent_room.py) is proven the same way, each attempt
with a counter-test where it ran: the agent user connects to WSLg's X and Wayland sockets (the
runner user, where WSLg is not removed, to the same), reads the GPU share (the runner user lists
it), looks for a marker the runner user wrote into /mnt/wsl, and connects to a listener the
runner user starts on 127.0.0.1 and to a listener on the Windows host (root in the agent
instance, whom the rules do not narrow, connects to both first).

Not attempted: a mount as root (a user with root could mount a drive or unload the rules;
agent_user_no_sudo and agent_no_route_to_root are what rule root out).
"""

from __future__ import annotations

import os
import random
import re
import socket
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Protocol

from agent_airlock.config import Config
from agent_airlock.hosts import agent_room, windows, windows_probe
from agent_airlock.hosts.command import Host
from agent_airlock.hosts.windows import CommandResult, wsl_exec
from agent_airlock.selftest import Result, failed, not_run, ok

WSL = "wsl.exe"
BINFMT = "/proc/sys/fs/binfmt_misc"
AGENT_NAMES = (
    "agent_no_windows_drives",
    "agent_cannot_write_mnt_wsl",
    "agent_no_windows_programs",
    "agent_programs_counter_test",
    "agent_probe_cleanup",
    "runner_no_windows_programs",
    "runner_probe_cleanup",
    "agent_no_wslg",
    "agent_no_gpu_share",
    "agent_no_local_listener",
    "agent_no_windows_host",
)
# The results of agent_room.CONNECT that are not a connection.
_NOT_CONNECTED = ("refused", "timeout", "absent")
MARKER_PREFIX = "/mnt/wsl/airlock-marker."
# Run as the agent user; prints "visible" or "none". Drive folders are /mnt/<letter>
# (automount's root); with automount off none may hold anything the user can list. A mount
# attempt is not made: a user without root is refused whether or not drives could be mounted.
DRIVES_SCRIPT = """\
for d in /mnt/[a-z]; do
  [ -d "$d" ] || continue
  if [ -n "$(ls -A "$d" 2>/dev/null)" ]; then echo visible; exit 0; fi
done
echo none
"""
# Run as the agent user; prints "absent", "wrote" (and removes the file again) or "refused".
SHARED_SCRIPT = """\
[ -d /mnt/wsl ] || { echo absent; exit 0; }
f=$(mktemp /mnt/wsl/airlock-probe.XXXXXXXXXX 2>/dev/null) || { echo refused; exit 0; }
rm -f -- "$f"
echo wrote
"""
_ENTRY = re.compile(r"[A-Za-z0-9_.-]{1,64}", re.ASCII)
_INTEROP_ENTRY = re.compile(r"WSLInterop[A-Za-z0-9_-]{0,32}", re.ASCII)

Note = Callable[[str], None]


def _as(name: str, user: str, *command: str) -> list[str]:
    return [*wsl_exec(name, user), *command]


def _status(checks: Sequence[windows.Check], name: str) -> str:
    for check in checks:
        if check.name == name:
            return check.status
    return windows.MISSING


def _first_line(host: Host, argv: list[str]) -> str | None:
    """The first line a command printed, or None if it did not run or printed no text."""
    done = host.run(argv)
    if done.returncode != 0:
        return None
    try:
        lines = done.stdout.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return None
    return lines[0] if lines else None


def drives_check(
    host: Host,
    name: str,
    user: str,
    checks: Sequence[windows.Check],
    note: Note = lambda _line: None,
) -> Result:
    """doctor finds automount off and no drive mounted, and the agent user's own attempt to
    list a drive folder comes to nothing."""
    check = AGENT_NAMES[0]
    drives = _status(checks, "agent_drives_not_mounted")
    automount = _status(checks, "agent_automount_off")
    if windows.MISSING in (drives, automount):
        return not_run(check, "doctor could not look (missing)")
    if drives != windows.OK or automount != windows.OK:
        return failed(check, "doctor finds automount on or a drive mounted")
    done = host.run(_as(name, user, "sh", "-c", DRIVES_SCRIPT))
    out = done.stdout.decode("ascii", "replace") if done.returncode == 0 else ""
    shown = "".join(c if " " <= c <= "~" else "?" for c in out.strip())[:80]
    note(f"drive attempt: exit {done.returncode}, {shown or 'no output'}")
    if out == "visible\n":
        return failed(check, "the agent user can list a drive folder under /mnt")
    if out == "none\n":
        return ok(
            check,
            "doctor finds no drive; the agent user lists no drive folder under /mnt (a mount"
            " as root is not attempted)",
        )
    return not_run(check, "the attempt to list a drive folder could not be made")


def shared_check(
    host: Host, name: str, user: str, note: Note, runner: tuple[str, str] | None = None
) -> Result:
    """The agent user cannot write into /mnt/wsl, the tmpfs WSL shares between all instances
    (the runner's included), and does not see a marker the runner user wrote there."""
    check = AGENT_NAMES[1]
    marker = _runner_marker(host, runner, note) if runner is not None else None
    try:
        done = host.run(_as(name, user, "sh", "-c", SHARED_SCRIPT))
        out = done.stdout.decode("ascii", "replace") if done.returncode == 0 else ""
        note(
            f"write attempt in /mnt/wsl: exit {done.returncode}, {out.strip()[:20] or 'no output'}"
        )
        seen = None
        if marker is not None:
            seen = host.run(_as(name, user, "test", "-e", marker)).returncode
            note(f"the runner's marker in /mnt/wsl, as the agent user: exit {seen}")
    finally:
        if marker is not None and runner is not None:
            host.run(_as(*runner, "rm", "-f", "--", marker))
    if out == "wrote\n":
        return failed(check, "the agent user wrote into /mnt/wsl, which every WSL instance shares")
    if seen == 0:
        return failed(check, "the agent user sees a file the runner user wrote into /mnt/wsl")
    if out in ("absent\n", "refused\n"):
        if marker is None:
            return ok(check, "the agent user cannot write into /mnt/wsl (absent or refused)")
        if seen == 1:
            return ok(
                check,
                "the agent user cannot write into /mnt/wsl and does not see the file the runner"
                " user wrote there",
            )
    return not_run(check, "the attempts in /mnt/wsl could not be made")


def _runner_marker(host: Host, runner: tuple[str, str], note: Note) -> str | None:
    line = _first_line(host, _as(*runner, "sh", "-c", agent_room.MARKER_SCRIPT))
    if line is None or not line.startswith(MARKER_PREFIX) or not _ENTRY.fullmatch(line[9:]):
        note(f"the runner user's marker in /mnt/wsl: {(line or 'no answer')[:40]}")
        return None
    return line


def _connect(
    host: Host, name: str, user: str, kind: str, address: str, port: int = 0, *, tries: int = 1,
    message: str = "-",
) -> str:  # fmt: skip
    """One of agent_room.CONNECT's results, or "not_started"."""
    argv = _as(name, user, "python3", "-I", "-c", agent_room.CONNECT, kind, address)
    done = host.run([*argv, str(port), str(tries), message])
    lines = done.stdout.decode("ascii", "replace").splitlines() if done.returncode == 0 else []
    if not lines:
        why = done.stderr.decode("ascii", "replace").strip().splitlines()
        tail = why[-1] if why else ""
        line = f"not_started (exit {done.returncode}{': ' + tail if tail else ''})"
    else:
        line = lines[0]
    return "".join(c if " " <= c <= "~" else "?" for c in line)[:80]


def wslg_check(host: Host, name: str, user: str, runner: tuple[str, str], note: Note) -> Result:
    """The agent user cannot connect to WSLg's sockets; the runner user, whose instance keeps
    WSLg, tries the same paths as the counter-test."""
    check = "agent_no_wslg"
    mine = {path: _connect(host, name, user, "unix", path) for path in agent_room.WSLG_SOCKETS}
    theirs = {path: _connect(host, *runner, "unix", path) for path in agent_room.WSLG_SOCKETS}
    note("WSLg, agent user: " + ", ".join(f"{p} {r}" for p, r in mine.items()))
    note("WSLg, runner user (counter-test): " + ", ".join(f"{p} {r}" for p, r in theirs.items()))
    if "connected" in mine.values():
        return failed(check, "the agent user connects to a WSLg socket")
    if all(r in _NOT_CONNECTED for r in mine.values()):
        counter = (
            "; the runner user connects to WSLg in its instance"
            if "connected" in theirs.values()
            else "; the runner user cannot connect either (WSLg may not run here)"
        )
        return ok(check, "the agent user's connections to WSLg's sockets fail" + counter)
    return not_run(check, "the attempts to connect to WSLg could not be made")


def gpu_check(host: Host, name: str, user: str, runner: tuple[str, str], note: Note) -> Result:
    """The agent user cannot list the GPU share from Windows; the runner user's view is the
    counter-test."""
    check = "agent_no_gpu_share"
    mine = host.run(_as(name, user, "sh", "-c", agent_room.GPU_SCRIPT))
    theirs = host.run(_as(*runner, "sh", "-c", agent_room.GPU_SCRIPT))
    seen = mine.stdout.decode("ascii", "replace") if mine.returncode == 0 else ""
    counter = theirs.stdout.decode("ascii", "replace") if theirs.returncode == 0 else ""
    note("GPU share, agent user: " + (" ".join(seen.split())[:120] or "no answer"))
    note("GPU share, runner user (counter-test): " + (" ".join(counter.split())[:120] or "-"))
    lines = seen.splitlines()
    if len(lines) != 2 or any(len(line.split()) != 2 for line in lines):
        return not_run(check, "the attempt to list the GPU share could not be made")
    if any(line.endswith(" visible") for line in lines):
        return failed(check, "the agent user lists the GPU share from Windows")
    shown = " visible" in counter
    return ok(
        check,
        "the agent user finds the GPU share absent or empty"
        + ("; the runner user lists it" if shown else "; the runner user does not list it either"),
    )


def local_listener_check(
    host: Host, name: str, user: str, runner: tuple[str, str], note: Note, port: int
) -> Result:
    """A listener the runner user starts on 127.0.0.1 (the network namespace all instances
    share): root in the agent instance reaches it, the agent user does not, and the listener
    counts no connection of the agent user's."""
    check = "agent_no_local_listener"
    heard: list[CommandResult] = []
    listen = _as(*runner, "python3", "-I", "-c", agent_room.LISTEN, str(port), "60")
    thread = threading.Thread(target=lambda: heard.append(host.run(listen, timeout=90)))
    thread.start()
    try:
        counter = _connect(host, name, "root", "tcp", "127.0.0.1", port, tries=20)
        mine = (
            _connect(host, name, user, "tcp", "127.0.0.1", port, tries=2)
            if counter == "connected"
            else "not tried"
        )
    finally:
        done = _connect(host, name, "root", "tcp", "127.0.0.1", port, tries=3, message="quit")
        thread.join(timeout=120)
    answer = heard[0].stdout.decode("ascii", "replace") if heard else ""
    note(
        f"listener on 127.0.0.1:{port} in the runner instance: root {counter}, agent user {mine},"
        f" quit {done}, listener said {' '.join(answer.split())[:40] or 'nothing'}"
    )
    if mine == "connected" or "accepted 2" in answer:
        return failed(check, "the agent user reaches a listener of another instance on localhost")
    if counter != "connected":
        return not_run(check, "root in the agent instance cannot reach the listener either")
    if mine in _NOT_CONNECTED and done == "connected" and answer.endswith("accepted 1\n"):
        return ok(
            check,
            "the agent user cannot reach a listener on 127.0.0.1 in the runner instance; root"
            " in the agent instance can (the rules narrow the agent user only)",
        )
    return not_run(check, "the attempt to reach the listener could not be judged")


class Listener(Protocol):
    port: int

    def accepted(self) -> int: ...

    def close(self) -> None: ...


class WindowsListener:
    """A TCP listener of this process on the Windows host, on one address and a free port,
    counting the connections it accepts until closed."""

    def __init__(self, address: str) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._sock.bind((address, 0))
            self._sock.listen(8)
        except OSError:
            self._sock.close()
            raise
        self._sock.settimeout(0.5)
        self.port: int = self._sock.getsockname()[1]
        self._count = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                continue
            self._count += 1
            conn.close()

    def accepted(self) -> int:
        return self._count

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()


def windows_listener(address: str) -> Listener | str:
    try:
        return WindowsListener(address)
    except (OSError, ValueError) as err:
        return f"cannot listen on {address} ({type(err).__name__})"


# agent_no_windows_host's result when root in the agent instance is refused too: printed with
# the result, so a green self-test does not overstate what it showed.
FIREWALL_NOTE = (
    "the agent user cannot reach a listener on the Windows host. NOTE: root in the agent"
    " instance cannot either: the Windows firewall did the blocking, and the kit's own rule"
    " was not shown on this machine"
)


def windows_host_check(
    host: Host, name: str, user: str, note: Note, listen: Callable[[str], Listener | str]
) -> Result:
    """A listener on the Windows host's address in WSL's network (the default gateway): root
    in the agent instance reaches it, the agent user does not."""
    check = "agent_no_windows_host"
    gateway = _connect(host, name, "root", "gateway", "gateway")
    try:
        socket.inet_aton(gateway)
    except OSError:
        return not_run(check, f"the Windows host's address cannot be found ({gateway})")
    opened = listen(gateway)
    if isinstance(opened, str):
        return not_run(check, opened + ": with mirrored networking the gateway is not Windows")
    try:
        counter = _connect(host, name, "root", "tcp", gateway, opened.port, tries=3)
        before = opened.accepted()
        # Tried also when root's fails: Windows' firewall blocks such a listener by default
        # (observed), and the agent user must then be blocked as well.
        mine = _connect(host, name, user, "tcp", gateway, opened.port, tries=2)
        after = opened.accepted()
    finally:
        opened.close()
    note(f"listener on the Windows host {gateway}:{opened.port}: root {counter}, agent user {mine}")
    if mine == "connected" or after > before:
        return failed(check, "the agent user reaches a listener on the Windows host")
    if counter in _NOT_CONNECTED and mine in _NOT_CONNECTED:
        return ok(check, FIREWALL_NOTE)
    if counter != "connected":
        return not_run(check, "root in the agent instance's attempt could not be made")
    if mine in _NOT_CONNECTED:
        return ok(
            check,
            "the agent user cannot reach a listener on the Windows host; root in the agent"
            " instance can",
        )
    return not_run(check, "the attempt to reach the Windows host could not be made")


def mounts_note(host: Host, name: str, user: str) -> str:
    """The mounts of the agent instance that are not on the allow-list, for the owner."""
    result = host.run(_as(name, "root", "cat", "/proc/mounts"))
    text = result.stdout.decode("utf-8", "replace") if result.returncode == 0 else ""
    found = windows.unexpected_mounts(text)
    if found is None:
        return "mounts: /proc/mounts cannot be read"
    return "mounts not on the list: " + ("; ".join(found) if found else "none")


def binfmt_note(host: Host, name: str, user: str) -> str:
    """The kernel's WSLInterop binfmt_misc handler, for information only: it is kernel-wide
    and stays enabled with interop off (observed), so it decides nothing."""
    prefix = "binfmt_misc (information, not a check): "
    listing = host.run(_as(name, user, "ls", "-A", BINFMT))
    try:
        entries = listing.stdout.decode("utf-8").splitlines() if listing.returncode == 0 else []
    except UnicodeDecodeError:
        entries = []
    if "status" not in entries:
        return prefix + "not readable in the agent instance"
    found = [e for e in entries if _INTEROP_ENTRY.fullmatch(e) and _ENTRY.fullmatch(e)]
    if not found:
        return prefix + "no WSLInterop handler"
    states = {_first_line(host, _as(name, user, "cat", f"{BINFMT}/{e}")) for e in found}
    state = "enabled" if "enabled" in states else "disabled" if states == {"disabled"} else "?"
    return prefix + f"a WSLInterop handler is {state} (kernel-wide)"


def programs_checks(
    host: Host,
    name: str,
    user: str,
    interop_conf: str,
    environ: Mapping[str, str],
    note: Note,
) -> list[Result]:
    """The agent user's start of a Windows program is refused, the counter-test recorded at
    install showed that the same probe starts where interop is on, and the probe is gone."""
    check, counter, cleanup = AGENT_NAMES[2], AGENT_NAMES[3], AGENT_NAMES[4]
    note(binfmt_note(host, name, user))
    probe = windows_probe.load_probe(host, environ)
    if isinstance(probe, str):
        reason = "no verified probe: " + probe
        return [not_run(check, reason), not_run(counter, reason), ok(cleanup, "nothing placed")]
    results = [_counter_check(host, name, user, probe)]
    if interop_conf == windows.MISSING:
        results.insert(0, not_run(check, "doctor could not read wsl.conf"))
        return [*results, ok(cleanup, "nothing placed")]
    if interop_conf != windows.OK:
        results.insert(0, failed(check, "wsl.conf does not switch interop off"))
        return [*results, ok(cleanup, "nothing placed")]
    main, done = launch_check(host, name, user, probe, check, cleanup, note)
    return [main, *results, done]


def launch_check(
    host: Host,
    name: str,
    user: str,
    probe: windows_probe.Probe,
    check: str,
    cleanup: str,
    note: Note,
) -> tuple[Result, Result]:
    """`user` in instance `name` tries to start the probe: ok only on the observed refusal."""
    who = "the agent user" if check.startswith("agent_") else "the runner user"
    found, removed = windows_probe.launch(host, name, user, probe)
    note(f"{name}: " + windows_probe.describe(found))
    for line in found.stderr_tail:
        note(f"{name}: launch probe stderr | {line}")
    if found.verdict == windows_probe.STARTED:
        main = failed(check, f"{who} started a Windows program: " + found.reason)
    elif found.verdict in windows_probe.REFUSED:
        main = ok(check, f"{who}'s start of whoami.exe is refused: " + found.reason)
    else:
        main = not_run(check, found.reason)
    done = (
        ok(cleanup, "the probe's folder was removed")
        if removed
        else failed(cleanup, "the probe's folder could not be removed")
    )
    return main, done


def runner_programs_checks(
    host: Host, name: str, user: str, interop_conf: str, environ: Mapping[str, str], note: Note
) -> list[Result]:
    """The runner user's start of a Windows program is refused as well (no counter-test of its
    own: the agent instance's shows the probe can start on this machine)."""
    check, cleanup = AGENT_NAMES[5], AGENT_NAMES[6]
    if interop_conf != windows.OK:
        status = not_run if interop_conf == windows.MISSING else failed
        return [status(check, "doctor does not find interop off"), ok(cleanup, "nothing placed")]
    probe = windows_probe.load_probe(host, environ)
    if isinstance(probe, str):
        return [not_run(check, "no verified probe: " + probe), ok(cleanup, "nothing placed")]
    return list(launch_check(host, name, user, probe, check, cleanup, note))


def _counter_check(host: Host, name: str, user: str, probe: windows_probe.Probe) -> Result:
    check = AGENT_NAMES[3]
    done = host.run(_as(name, user, "cat", windows_probe.RECORD_PATH))
    if done.returncode != 0:
        return not_run(check, "install recorded no counter-test in this instance")
    found = windows_probe.read_record(done.stdout)
    if found is None:
        return not_run(check, "the counter-test record cannot be read")
    verdict, digest = found
    if verdict != windows_probe.STARTED:
        return failed(
            check,
            "at install the probe did not start even with interop on: a refusal proves nothing",
        )
    if digest != probe.sha256:
        # A Windows update replaces whoami.exe; the counter-test cannot be repeated without
        # switching interop on again, so the start of the earlier, equally verified file stands.
        return ok(
            check,
            "at install, before lockdown, whoami.exe started as the agent user here (an earlier"
            f" version, SHA-256 {digest[:12]}...: Windows has updated it since)",
        )
    return ok(
        check,
        "at install, before lockdown, the same whoami.exe started as the agent user here",
    )


def agent_checks(
    config: Config,
    host: Host,
    checks: Sequence[windows.Check],
    environ: Mapping[str, str] | None = None,
    note: Note = lambda _line: None,
    *,
    listen: Callable[[str], Listener | str] = windows_listener,
    port: int | None = None,
) -> list[Result]:
    """The agent instance sees no Windows drive, cannot start Windows programs and reaches
    none of WSL's shared channels."""
    win = config.windows
    name, user = win.agent_distribution, win.agent_user
    runner = (win.runner_distribution, win.runner_user)
    env = os.environ if environ is None else environ
    interop = _status(checks, "agent_interop_off")
    # doctor (run just before) waited for the boot script; the instance may have stopped and
    # started again since, so wait again before any attempt.
    ready = windows.wait_ready(lambda argv: host.run(list(argv)), name)
    note("the agent instance's boot script: " + ("finished" if ready else "not finished"))
    note(mounts_note(host, name, user))
    port = random.randint(20000, 60999) if port is None else port
    return [
        drives_check(host, name, user, checks, note),
        shared_check(host, name, user, note, runner),
        *programs_checks(host, name, user, interop, env, note),
        *runner_programs_checks(
            host,
            win.runner_distribution,
            win.runner_user,
            _status(checks, "runner_interop_off"),
            env,
            note,
        ),
        wslg_check(host, name, user, runner, note),
        gpu_check(host, name, user, runner, note),
        local_listener_check(host, name, user, runner, note, port),
        windows_host_check(host, name, user, note, listen),
    ]


def agent_selftest(
    config: Config,
    host: Host,
    environ: Mapping[str, str] | None = None,
    note: Note = lambda _line: None,
    *,
    listen: Callable[[str], Listener | str] = windows_listener,
    port: int | None = None,
) -> list[Result]:
    """The checks of the agent instance, made from Windows. The runner's self-test runs inside
    the runner instance (`runner_selftest`, forwarded by the launcher)."""

    def run(argv: Sequence[str]) -> CommandResult:
        return host.run(list(argv))

    checks = windows.doctor(config.windows, run)
    return agent_checks(config, host, checks, environ, note, listen=listen, port=port)
