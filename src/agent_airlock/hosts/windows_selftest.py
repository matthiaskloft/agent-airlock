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
# Doctor's checks of what the Windows half set up in both instances (windows.CHECK_NAMES), as
# runner_host is for the runner's host: the attempts prove nothing if a prerequisite is broken
# (the agent user could become root and lift the rules).
WSL_HOST_NAME = "wsl_host"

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
    "agent_no_new_privileges",
)
# The results of agent_room.CONNECT that are not a connection.
_NOT_CONNECTED = ("refused", "timeout", "absent", "error PermissionError")
# The agent user's refusals by its rules: at once (a TCP or UDP refusal, or a datagram the
# local rules drop before it leaves). A timeout instead means the refusal's answer was lost.
_FAST = ("refused", "error PermissionError")
# An IPv6 address off this host (the documentation prefix: nothing answers there) the agent user
# tries: every IPv6 packet of its is refused at once, whatever the address. Root's attempt is
# only recorded.
PUBLIC_V6 = "2001:db8::1"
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
    """A listener the runner user starts on <port> (the network namespace all instances share):
    TCP on 127.0.0.1 and ::1 and UDP on 127.0.0.1. Root in the agent instance reaches each; the
    agent user is refused at once on each, and the listener counts nothing of the agent user's.
    A public IPv6 address is tried as well (all IPv6 is refused to the agent user)."""
    check = "agent_no_local_listener"
    heard: list[CommandResult] = []
    listen = _as(*runner, "python3", "-I", "-c", agent_room.LISTEN, str(port), "60")
    thread = threading.Thread(target=lambda: heard.append(host.run(listen, timeout=90)))
    thread.start()
    targets = (("tcp", "127.0.0.1"), ("udp", "127.0.0.1"), ("tcp", "::1"))
    root: dict[str, str] = {}
    mine: dict[str, str] = {}
    try:
        root["tcp 127.0.0.1"] = _connect(host, name, "root", "tcp", "127.0.0.1", port, tries=20)
        for kind, address in targets[1:]:
            root[f"{kind} {address}"] = _connect(host, name, "root", kind, address, port, tries=2)
        for kind, address in targets:
            mine[f"{kind} {address}"] = _connect(host, name, user, kind, address, port, tries=2)
    finally:
        done = _connect(host, name, "root", "tcp", "127.0.0.1", port, tries=3, message="quit")
        thread.join(timeout=120)
    answer = heard[0].stdout.decode("ascii", "replace") if heard else ""
    words = answer.split()
    v6 = "v6" in words[:2]
    counts = dict(w.split("=", 1) for w in words if "=" in w)
    net_root = _connect(host, name, "root", "tcp", PUBLIC_V6, 443, tries=1)
    net_mine = _connect(host, name, user, "tcp", PUBLIC_V6, 443, tries=1)
    note(
        f"listener on port {port} in the runner instance (IPv6 on lo: {'yes' if v6 else 'no'}):"
        f" root {root}, agent user {mine}, quit {done}, listener counted {counts or 'nothing'};"
        f" IPv6 {PUBLIC_V6}: root {net_root}, agent user {net_mine}"
    )
    if not v6:
        root.pop("tcp ::1")
        mine.pop("tcp ::1")
    if "connected" in mine.values() or net_mine == "connected":
        return failed(check, "the agent user reaches a listener of another instance, or IPv6")
    expected = {"tcp4": "1", "udp": "1", "tcp6": "1" if v6 else "0"}
    if counts and any(int(counts.get(k, "0")) > int(v) for k, v in expected.items()):
        return failed(check, "the listener counted a connection of the agent user's")
    if any(r != "connected" for r in root.values()):
        return not_run(check, f"root in the agent instance cannot reach the listener ({root})")
    slow = [k for k, r in mine.items() if r == "timeout"]
    if net_mine == "timeout":
        slow.append(f"tcp {PUBLIC_V6}")
    if slow:
        return failed(
            check, f"the agent user's attempt timed out instead of a refusal at once: {slow}"
        )
    # Off the host, IPv6 is refused by its own rule (::1 is refused by the loopback rule first).
    # Where this host has no IPv6 route at all, the attempt ends before any rule (root's too):
    # there IPv6 cannot leave the host, and doctor checks the rule is loaded.
    no_route = net_mine == net_root == "error OSError"
    if net_mine not in _FAST and not no_route:
        return not_run(check, f"the agent user's IPv6 attempt could not be judged ({net_mine})")
    if (
        all(r in _FAST for r in mine.values())
        and done == "connected"
        and counts == {k: v for k, v in expected.items()}
    ):
        shown = "TCP on 127.0.0.1" + (" and ::1" if v6 else "") + " and UDP on 127.0.0.1"
        v6_note = "; IPv6 on lo is absent on this host, so ::1 was not tried" if not v6 else ""
        v6_note += (
            "; this host has no IPv6 route (root's attempt failed alike), so the IPv6 rule was"
            " not exercised: doctor checks it is loaded"
            if no_route
            else f"; refused at once on IPv6 off the host ({PUBLIC_V6})"
        )
        return ok(
            check,
            f"the agent user is refused at once on {shown} in the runner instance; root in"
            f" the agent instance reaches each (the rules narrow the agent user only){v6_note}",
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
    host: Host,
    name: str,
    user: str,
    note: Note,
    listen: Callable[[str], Listener | str],
    addresses: Sequence[str] = (),
) -> Result:
    """Listeners on the Windows host: on its address in WSL's network (the default gateway) and
    on each of its other addresses (`addresses`). The agent user is refused at once on each,
    and no listener counts a connection of it. Root in the agent instance is the counter-test:
    where it connects, the kit's own rule is shown; where the Windows firewall refuses root too,
    only the firewall is."""
    check = "agent_no_windows_host"
    gateway = _connect(host, name, "root", "gateway", "gateway")
    try:
        socket.inet_aton(gateway)
    except OSError:
        return not_run(check, f"the Windows host's address cannot be found ({gateway})")
    targets = [gateway] + [a for a in addresses if a != gateway]
    opened: dict[str, Listener] = {}
    for address in targets:
        made = listen(address)
        if isinstance(made, str):
            if address == gateway:
                for other in opened.values():
                    other.close()
                return not_run(
                    check, made + ": with mirrored networking the gateway is not Windows"
                )
            # An address not tried is not shown refused: the check cannot be made in full.
            for other in opened.values():
                other.close()
            return not_run(
                check, f"no listener could be made on the Windows host {address}: {made}"
            )
        opened[address] = made
    root: dict[str, str] = {}
    mine: dict[str, str] = {}
    counted: dict[str, int] = {}
    try:
        for address, made in opened.items():
            root[address] = _connect(host, name, "root", "tcp", address, made.port, tries=3)
            before = made.accepted()
            mine[address] = _connect(host, name, user, "tcp", address, made.port, tries=2)
            counted[address] = made.accepted() - before
    finally:
        for made in opened.values():
            made.close()
    for address in opened:
        note(
            f"listener on the Windows host {address}:{opened[address].port}: root"
            f" {root[address]}, agent user {mine[address]}"
        )
    if "connected" in mine.values() or any(counted.values()):
        return failed(check, "the agent user reaches a listener on the Windows host")
    slow = [a for a, r in mine.items() if r == "timeout"]
    if slow:
        return failed(
            check, f"the agent user's attempt timed out instead of a refusal at once: {slow}"
        )
    if not all(r in _FAST for r in mine.values()):
        return not_run(check, "the attempt to reach the Windows host could not be made")
    if not all(r == "connected" or r in _NOT_CONNECTED for r in root.values()):
        return not_run(check, "root in the agent instance's attempt could not be made")
    reached = [a for a, r in root.items() if r == "connected"]
    if not reached:
        return ok(check, FIREWALL_NOTE)
    walled = [a for a in root if a not in reached]
    text = (
        f"the agent user is refused at once on the Windows host ({', '.join(root)}); root in"
        f" the agent instance reaches {', '.join(reached)}"
    )
    if walled:
        text += (
            f". NOTE: on {', '.join(walled)} root is not let through either (the Windows firewall,"
            " or Windows does not accept packets for that address from WSL's network): the kit's"
            " own rule was shown on the others, not there"
        )
    return ok(check, text)


def nnp_check(host: Host, name: str, user: str, note: Note) -> Result:
    """No new privileges in the agent's sessions: a set-uid copy of `id` (made by the self-test
    and removed again) run through the agent user's login shell keeps the agent user's uid. The
    counter-test runs the same file with `wsl --exec`, which skips the shell: there the set-uid
    bit works, which is why install removes every set-uid bit (doctor: agent_no_route_to_root)."""
    check = "agent_no_new_privileges"
    folder, program = agent_room.NNP_DIR, agent_room.NNP_PROGRAM
    made = host.run(
        _as(name, "root", "sh", "-c",
            f"install -d -m 0755 -o root -g root {folder} && cp /usr/bin/id {program}"
            f" && chown root:root {program} && chmod 4755 {program}")
    )  # fmt: skip
    try:
        if made.returncode != 0:
            return not_run(check, "the set-uid test program could not be made")
        shell = host.run(_as(name, user, agent_room.SHELL_PATH, "-c", agent_room.NNP_LOOK))
        bare = host.run(_as(name, user, program, "-u"))
    finally:
        removed = host.run(_as(name, "root", "rm", "-rf", "--", folder)).returncode == 0
        gone = host.run(_as(name, "root", "test", "-e", folder)).returncode == 1
    if not (removed and gone):
        # A root-owned set-uid program left behind is itself a route to root.
        return failed(
            check, f"the set-uid test program could not be removed: remove {folder} as root"
        )
    seen = shell.stdout.decode("ascii", "replace").split() if shell.returncode == 0 else []
    counter = bare.stdout.decode("ascii", "replace").strip() if bare.returncode == 0 else ""
    note(f"set-uid id: through the agent's shell {' '.join(seen) or 'no answer'}; with wsl --exec"
         f" {counter or 'no answer'}")  # fmt: skip
    if seen[:1] == ["0"]:
        return failed(check, "a set-uid program raises the agent's session to root")
    if seen != [str(agent_room.AGENT_UID), "NoNewPrivs:", "1"]:
        return not_run(check, "the attempt through the agent's shell could not be judged")
    if counter != "0":
        return not_run(
            check, "the counter-test (the same program with wsl --exec) did not gain root"
        )
    return ok(
        check,
        "a set-uid program does not raise the agent's session (no new privileges); with"
        " wsl --exec, which skips the shell, it does: install removes every set-uid bit",
    )


def mounts_note(host: Host, name: str, user: str) -> str:
    """The mounts of the agent instance that are not on the allow-list, for the owner."""
    result = host.run(_as(name, "root", "cat", "/proc/mounts"))
    text = result.stdout.decode("utf-8", "replace") if result.returncode == 0 else ""
    found = windows.unexpected_mounts(text, ((agent_room.HOME_PATH, "ext4"),))
    if found is None:
        return "mounts: /proc/mounts cannot be read"
    return "mounts not on the list: " + ("; ".join(found) if found else "none")


def wsl_version(host: Host) -> tuple[int, int, int] | None:
    """The installed WSL version, None if it cannot be read (the launch checks are then not_run:
    which version the probe's reasoning is judged on must be known)."""
    from agent_airlock.hosts.windows_install import parse_wsl_version

    done = host.run(["wsl.exe", "--version"])
    return parse_wsl_version(done.stdout) if done.returncode == 0 else None


def _dotted(version: tuple[int, int, int]) -> str:
    return "{}.{}.{}".format(*version)


def wsl_version_note(found: tuple[int, int, int] | None) -> str:
    confirmed = _dotted(windows_probe.CONFIRMED_WSL)
    if found is None:
        return f"WSL version: cannot be read (the launch probe was last confirmed on {confirmed})"
    return f"WSL version {_dotted(found)} (the launch probe was last confirmed on {confirmed})"


def unconfirmed(found: tuple[int, int, int]) -> str:
    """Added to a launch check's ok reason on a WSL newer than the one the probe was last
    confirmed on: information, not a fault (the probe's facts still decide; the live test in
    CI, started by hand, confirms a new version)."""
    if found <= windows_probe.CONFIRMED_WSL:
        return ""
    return (
        f" (installed WSL {_dotted(found)}; this check was last confirmed on"
        f" {_dotted(windows_probe.CONFIRMED_WSL)} and has not been confirmed on"
        f" {_dotted(found)} yet)"
    )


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
    version = wsl_version(host)
    note(wsl_version_note(version))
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
    if version is None:
        results.insert(0, not_run(check, "the WSL version cannot be read"))
        return [*results, ok(cleanup, "nothing placed")]
    main, done = launch_check(host, name, user, probe, check, cleanup, note, version)
    return [main, *results, done]


def launch_check(
    host: Host,
    name: str,
    user: str,
    probe: windows_probe.Probe,
    check: str,
    cleanup: str,
    note: Note,
    version: tuple[int, int, int],
) -> tuple[Result, Result]:
    """`user` in instance `name` tries to start the probe: ok only on the observed refusal."""
    who = "the agent user" if check.startswith("agent_") else "the runner user"
    found, removed = windows_probe.launch(host, name, user, probe)
    note(f"{name}: " + windows_probe.describe(found))
    for line in found.stderr_tail:
        note(f"{name}: launch probe stderr | {line}")
    if found.verdict in windows_probe.FAILED:
        main = failed(check, f"{who} can start Windows programs: " + found.reason)
    elif found.verdict in windows_probe.REFUSED:
        reason = f"{who}'s start of whoami.exe is refused: " + found.reason
        main = ok(check, reason + unconfirmed(version))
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
    version = wsl_version(host)
    if version is None:
        return [not_run(check, "the WSL version cannot be read"), ok(cleanup, "nothing placed")]
    return list(launch_check(host, name, user, probe, check, cleanup, note, version))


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
    """Doctor's checks of the Windows half (wsl_host), then the attempts: the agent instance
    sees no Windows drive, cannot start Windows programs and reaches none of WSL's shared
    channels."""
    env = os.environ if environ is None else environ
    port = random.randint(20000, 60999) if port is None else port
    for check in checks:
        for found in check.found:
            note(f"doctor: {check.name}: {found}")
    attempts = _agent_attempts(config, host, checks, env, note, listen, port)
    return [wsl_host_result(checks), *attempts]


def wsl_host_result(checks: Sequence[windows.Check]) -> Result:
    """failed if doctor finds a check of the Windows half wrong, not_run if one is missing or
    cannot be read, ok only when every one of them is ok."""
    found = {c.name: c.status for c in checks}
    # Without the runner's share check: the runner instance keeps WSL's shares on every WSL
    # (windows.SHARE_CHECKS, docs/install-windows.md known limits); the agent's is kept.
    wanted = tuple(n for n in windows.CHECK_NAMES if n not in windows.SHARE_CHECKS)
    wrong = [n for n in wanted if found.get(n) == "wrong"]
    other = [n for n in wanted if found.get(n) not in ("ok", "wrong")]
    if wrong:
        return failed(WSL_HOST_NAME, "doctor finds wrong: " + " ".join(wrong))
    if other:
        return not_run(WSL_HOST_NAME, "doctor finds missing or unreadable: " + " ".join(other))
    return ok(
        WSL_HOST_NAME,
        "every doctor check of the Windows half is ok, except the runner's shares (a known"
        " limit of WSL)",
    )


def _agent_attempts(
    config: Config,
    host: Host,
    checks: Sequence[windows.Check],
    env: Mapping[str, str],
    note: Note,
    listen: Callable[[str], Listener | str],
    port: int,
) -> list[Result]:
    win = config.windows_host()
    name, user = win.agent_distribution, win.agent_user
    runner = (win.runner_distribution, win.runner_user)
    interop = _status(checks, "agent_interop_off")
    run = lambda argv: host.run(list(argv))  # noqa: E731

    def gated(names: Sequence[str], attempt: Callable[[], Result | list[Result]]) -> list[Result]:
        # Before every attempt in the agent instance: WSL may have stopped it while idle (the
        # runner's probe takes over 10 s), and an attempt in the start-up gap would mislead.
        if not windows.wait_ready(run, name):
            return [not_run(n, "the agent instance's boot script had not finished") for n in names]
        found = attempt()
        return found if isinstance(found, list) else [found]

    ready = windows.wait_ready(run, name)
    note("the agent instance's boot script: " + ("finished" if ready else "not finished"))
    note(mounts_note(host, name, user))

    def host_addresses() -> list[str] | None:
        found = windows.host_interfaces(run, env)
        if found is None:
            note("the Windows host's addresses: cannot be read (Get-NetIPAddress)")
            return None
        addresses = [str(i.ip) for i in found if not i.ip.is_link_local]
        note("the Windows host's addresses: " + ", ".join(addresses))
        return addresses

    def windows_host() -> Result:
        addresses = host_addresses()
        if addresses is None:
            # Unknown addresses are not an empty list: one not tried could be reachable.
            return not_run(
                AGENT_NAMES[10], "the Windows host's addresses cannot be read (Get-NetIPAddress)"
            )
        return windows_host_check(host, name, user, note, listen, addresses)

    return [
        *gated(AGENT_NAMES[:1], lambda: drives_check(host, name, user, checks, note)),
        *gated(AGENT_NAMES[1:2], lambda: shared_check(host, name, user, note, runner)),
        *gated(AGENT_NAMES[2:5], lambda: programs_checks(host, name, user, interop, env, note)),
        *runner_programs_checks(
            host,
            win.runner_distribution,
            win.runner_user,
            _status(checks, "runner_interop_off"),
            env,
            note,
        ),
        *gated(AGENT_NAMES[7:8], lambda: wslg_check(host, name, user, runner, note)),
        *gated(AGENT_NAMES[8:9], lambda: gpu_check(host, name, user, runner, note)),
        *gated(
            AGENT_NAMES[9:10], lambda: local_listener_check(host, name, user, runner, note, port)
        ),
        *gated(
            AGENT_NAMES[10:11],
            windows_host,
        ),
        *gated(AGENT_NAMES[11:12], lambda: nnp_check(host, name, user, note)),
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
        return host.run(list(argv), timeout=windows.command_timeout(argv))

    checks = windows.doctor(config.windows_host(), run)
    return agent_checks(config, host, checks, environ, note, listen=listen, port=port)
