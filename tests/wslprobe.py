"""The launch probe and the drive attempts as real WSL 2 answered them (WSL 3.0.5, kernel 6.18,
GitHub's windows-latest): a simulated Windows side (whoami.exe, PowerShell's signature check)
and the probe's part of one instance. Invented data only."""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field

from fakehost import ok
from linuxworld import unwrapped

from agent_airlock.hosts import agent_room, windows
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
# WSL's handler as mini_init registers it, as /proc/sys/fs/binfmt_misc/WSLInterop shows it.
INTEROP_HANDLER = {
    "name": "WSLInterop",
    "readable": True,
    "enabled": True,
    "interpreter": "/init",
    "flags": "PF",
    "magic": "4d5a",
}


def wrapper_out(
    *,
    interop_env: bool = False,
    handlers: list[dict[str, object]] | None = None,
    exit_code: int | None = 1,
    size: int = 0,
    named: bool = False,
    seconds: float = 10.031,
    errno: int | None = None,
    raw: dict[str, object] | None = None,
) -> bytes:
    """What the probe's wrapper (windows_probe.WRAPPER) prints: one JSON line."""
    if raw is not None:
        return json.dumps(raw).encode() + b"\n"
    found: dict[str, object] = {
        "interop_env": interop_env,
        "handlers": [INTEROP_HANDLER] if handlers is None else handlers,
    }
    if errno is not None:
        found["exec_errno"] = errno
    else:
        found.update(exit=exit_code, stdout_bytes=size, named=named, seconds=seconds)
    return json.dumps(found, sort_keys=True).encode() + b"\n"


# Interop off: /init runs, waits 10 s for Windows, ends with exit 1, and logs this on stderr
# (shown to the owner, never judged).
VSOCK_LOG = b"<3>WSL (137 - ) ERROR: UtilAcceptVsock:281: accept4 failed 110\n"
REFUSAL = CommandResult(0, wrapper_out(), VSOCK_LOG)
# Interop on: whoami.exe prints `<machine>\\<user>` and exits 0; WSL_INTEROP is set.
STARTED = ok(wrapper_out(interop_env=True, exit_code=0, size=14, named=True, seconds=0.84))
SIGNATURE_ARGV = tuple(wp.signature_argv(POWERSHELL, PROBE_SRC))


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
        cmd = unwrapped(cmd)[1]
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
            return self.launch
        if self.files.get(path) != PROBE_DATA:
            return ok(wrapper_out(errno=2))  # ENOENT
        return STARTED if self.interop_on else REFUSAL


# The Windows host's IPv4 addresses (Get-NetIPAddress): its address in WSL's network, a public
# one on the institute's network, loopback.
ADDRESSES_ARGV = tuple(windows.addresses_argv(POWERSHELL))
HOST_ADDRESSES = b"172.20.0.1/20\r\n203.0.113.7/24\r\n127.0.0.1/8\r\n"


def windows_side(argv: tuple[str, ...], _stdin: bytes | None) -> CommandResult | None:
    """PowerShell's answers: the probe's signature, the host's addresses."""
    if argv == SIGNATURE_ARGV:
        return SIGNED
    if argv == ADDRESSES_ARGV:
        return CommandResult(0, HOST_ADDRESSES, b"")
    return None


def launch_argv(argv: tuple[str, ...]) -> tuple[str, str, str] | None:
    """(instance, user, path) of a launch: the probe's wrapper, started as the user."""
    if len(argv) == 13 and argv[8:12] == ("python3", "-I", "-c", wp.WRAPPER):
        assert tuple(wp.launch_argv(argv[2], argv[4], argv[12])) == argv
        return argv[2], argv[4], argv[12]
    return None


class FakeListener:
    """The self-test's listener on the Windows host."""

    def __init__(self, port: int = 50123) -> None:
        self.port = port
        self.count = 0
        self.closed = False

    def accepted(self) -> int:
        return self.count

    def close(self) -> None:
        self.closed = True


@dataclass
class Room:
    """WSL's shared channels as both instances see them, after the agent instance's boot script
    (hosts/agent_room.py) has run: the attempts of the self-test, answered."""

    agent_dist: str = "lab-agents"
    closed: bool = True  # the boot script removed WSLg, /mnt/wsl and the GPU share
    rules: bool = True  # the agent user's network rules are loaded
    wslg: bool = True  # WSLg runs: the runner user connects
    windows_open: bool = True  # the Windows firewall lets root reach the listener
    windows_listen: bool = True  # this process can listen on the gateway address (NAT mode)
    # The X server's abstract socket refuses the agent user (unknown on real WSL: CI shows).
    abstract_refused: bool = True
    gateway: str = "172.20.0.1"
    # The Windows host's other addresses, as windows_side lists them; root reaches those in
    # `reached` (the Windows firewall decides, per address).
    others: tuple[str, ...] = ("203.0.113.7",)
    reached: tuple[str, ...] = ("203.0.113.7",)
    v6: bool = True  # IPv6 on lo: the listener also listens on ::1
    # How the agent user's refusals arrive: "refused" (at once, as the rules promise) or
    # "timeout" (the refusal's answer was lost, as round 9's review found on real WSL).
    refusal: str = "refused"
    nnp: bool = True  # the waiting shell sets no_new_privs
    v6_route: bool = False  # this host routes IPv6 off the host (CI's does not: error OSError)
    v6_refusal: str = "refused"  # the agent user's off-host IPv6 attempt, where routed
    marker: str | None = None
    local_accepted: dict[str, int] = field(default_factory=lambda: {"tcp4": 0, "tcp6": 0, "udp": 0})
    listener: FakeListener | None = None
    listeners: dict[str, FakeListener] = field(default_factory=dict)
    quit: threading.Event = field(default_factory=threading.Event)
    nnp_made: bool = False
    unbindable: tuple[str, ...] = ()  # Windows addresses no listener can be made on
    nnp_removable: bool = True  # removing the set-uid test program succeeds

    def listen(self, address: str) -> FakeListener | str:
        assert address in (self.gateway, *self.others), address
        if not self.windows_listen or address in self.unbindable:
            return f"cannot listen on {address} (OSError)"
        made = FakeListener(50123 + len(self.listeners))
        self.listeners[address] = made
        if address == self.gateway:
            self.listener = made
        return made

    def handle(self, dist: str, user: str, cmd: tuple[str, ...]) -> CommandResult | None:
        agent = dist == self.agent_dist
        narrowed = agent and user != "root" and self.rules
        if cmd[:4] == ("python3", "-I", "-c", agent_room.CONNECT):
            kind, address, port, _tries, message = cmd[4:9]
            assert "" not in cmd, cmd  # wsl.exe drops an empty argument (observed)
            if kind == "gateway":
                assert agent and user == "root"
                return ok(f"{self.gateway}\n".encode())
            if kind == "unix":
                assert address in agent_room.WSLG_SOCKETS
                if address.startswith("@"):  # the shared network namespace: no mount needed
                    if not self.wslg or (agent and self.abstract_refused):
                        return ok(b"refused\n")
                    return ok(b"connected\n")
                if agent and self.closed:
                    return ok(b"absent\n")
                return ok(b"connected\n" if self.wslg else b"refused\n")
            if address in ("127.0.0.1", "::1"):
                if narrowed:
                    return ok(f"{self.refusal}\n".encode())
                if address == "::1" and not self.v6:
                    return ok(b"error OSError\n")
                if message == "quit":
                    self.quit.set()
                else:
                    key = "udp" if kind == "udp" else ("tcp6" if address == "::1" else "tcp4")
                    self.local_accepted[key] += 1
                return ok(b"connected\n")
            if ":" in address:  # an IPv6 address off the host
                if not self.v6_route:  # no route: the attempt ends before any rule
                    return ok(b"error OSError\n")
                return ok(f"{self.v6_refusal}\n".encode() if narrowed else b"timeout\n")
            made = self.listeners[address]
            assert int(port) == made.port and kind == "tcp"
            if narrowed:
                return ok(f"{self.refusal}\n".encode())
            open_here = self.windows_open and (address == self.gateway or address in self.reached)
            if not open_here:
                return ok(b"timeout\n")
            made.count += 1
            return ok(b"connected\n")
        if cmd[:4] == ("python3", "-I", "-c", agent_room.LISTEN):
            assert not agent and user != "root"
            self.quit.wait(5)
            counts = " ".join(f"{k}={v}" for k, v in self.local_accepted.items())
            return ok(f"ready {'v6' if self.v6 else 'no-v6'}\naccepted {counts}\n".encode())
        if (
            agent
            and user == "root"
            and cmd[:2] == ("sh", "-c")
            and agent_room.NNP_PROGRAM in cmd[2]
        ):
            self.nnp_made = True
            return ok()
        if agent and cmd == (agent_room.SHELL_PATH, "-c", agent_room.NNP_LOOK):
            assert self.nnp_made and user != "root"
            look = (
                f"{agent_room.AGENT_UID}\nNoNewPrivs:\t1\n" if self.nnp else "0\nNoNewPrivs:\t0\n"
            )
            return ok(look.encode())
        if agent and cmd == (agent_room.NNP_PROGRAM, "-u"):
            assert self.nnp_made and user != "root"
            return ok(b"0\n")
        if agent and cmd == ("rm", "-rf", "--", agent_room.NNP_DIR):
            if not self.nnp_removable:
                return CommandResult(1, b"", b"")
            self.nnp_made = False
            return ok()
        if agent and cmd == ("test", "-e", agent_room.NNP_DIR):
            return ok() if self.nnp_made else CommandResult(1, b"", b"")
        if cmd == ("sh", "-c", agent_room.GPU_SCRIPT):
            state = "absent" if agent and self.closed else "visible"
            return ok(f"/usr/lib/wsl/drivers {state}\n/usr/lib/wsl/lib {state}\n".encode())
        if cmd == ("sh", "-c", agent_room.MARKER_SCRIPT):
            assert not agent
            self.marker = "/mnt/wsl/airlock-marker.Kq3ZpX0aB1"
            return ok(f"{self.marker}\n".encode())
        if self.marker is not None and cmd == ("test", "-e", self.marker):
            return ok() if not (agent and self.closed) else CommandResult(1, b"", b"")
        if self.marker is not None and cmd == ("rm", "-f", "--", self.marker):
            assert not agent
            self.marker = None
            return ok()
        return None
